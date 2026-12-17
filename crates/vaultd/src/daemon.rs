//! Request handling: authorization, unlock with rate limiting, the vault
//! operations, rollback refusal and idle lock.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use vault_core::device::{DeviceKey, HwKind, StandbyKey};
use vault_core::generator;
use vault_core::item::{ItemData, ItemKind, ItemMerge, KeyData};
use vault_core::origin::{Origin, may_fill};
use vault_core::registry::{self, DeviceRecord, Platform};
use vault_core::{
    Factor, HwKey, ItemId, KdfCost, KeyslotMeta, OsRandom, ParkedKey, ParsedVault, PcrPolicy,
    SecureRandom, SlotId, Unlock, Vault,
};
use vault_hw::protect::ProtectedKey;
use vault_ipc::{
    AppApproval, CLOUD_COPY_FILE, CLOUD_DEVICE_FILE, CLOUD_HELPER_FILE, CLOUD_SETTING, ClientScope,
    ClientToken, CloudDevice, CloudInfo, CloudSettings, DeviceInfo, Envelope, HelperStatus,
    ImportFormat, ItemSummary, PageWarning, PasskeyRefusal, PasskeySlot, PasswordStyle,
    QuickUnlockInfo, Request, Response, SENDS_SETTING, Secret, SentSend, SlotInfo, StatusInfo,
    SyncInfo, UnlockMethod, UserVerification,
};
use zeroize::Zeroizing;

use crate::approve::{Approver, PairPrompt, PasskeyAnswer, ReauthFactor, ReauthPrompt};
use crate::healthjob::HealthJob;
use crate::hw::Hardware;
use crate::store::Store;
use crate::sync::Folder;
use crate::{passkeys, pgp, phishing, ssh};
use vault_core::identity::Identity;

mod activity;

/// Relying party ID for FIDO2 credentials created by this daemon.
pub const RP_ID: &str = vault_hw::RP_ID;

const NO_UPLOAD: &str = "no breach list is being sent";

/// Failed attempts allowed before backoff starts.
const FREE_ATTEMPTS: u32 = 3;
/// Longest wait between attempts.
const MAX_BACKOFF: Duration = Duration::from_secs(300);
/// Longest quick unlock window after a full unlock.
const MAX_QUICK_HOURS: u32 = 24;
/// Failed Windows Hello or Touch ID attempts before the quick unlock key is forgotten.
const QUICK_ATTEMPTS: u32 = 3;
/// What the presence prompt says when quick unlock is turned on.
pub const QUICK_ON_MESSAGE: &str = "Turn on quick unlock for Secret Vault";
/// Default seconds a re-auth check keeps its grant for that client and item
/// (docs/design/item-reauth.md); 0 asks again every time.
const DEFAULT_REAUTH_SECS: u32 = 60;
/// The longest re-auth window [`Daemon::set_reauth_window`] accepts.
const MAX_REAUTH_SECS: u32 = 300;

pub struct Daemon {
    store: Store,
    hw: Hardware,
    cost: KdfCost,
    idle: Duration,
    vault: Option<Vault>,
    last_activity: Instant,
    rollback: bool,
    failures: u32,
    next_attempt: Option<Instant>,
    approver: Option<Arc<dyn Approver>>,
    prompting: bool,
    next_prompt: Option<Instant>,
    device: u64,
    sync: Option<SyncState>,
    /// Set by a request that used a key marked `confirm`: its title and the
    /// purpose. The server asks the user before releasing the response.
    pending_use: Option<(String, String)>,
    /// Quick unlock window in hours; 0 is off.
    quick_hours: u32,
    /// When quick unlock stops working: the last full unlock plus
    /// `quick_hours`. Wall clock, so time asleep counts.
    quick_until: Option<SystemTime>,
    /// While locked with quick unlock on: the vault key, wrapped.
    parked: Option<Parked>,
    /// Panic signals received through the sync folder.
    panic_rx: crate::panic::Receiver,
    /// Programs allowed to use the Secret Service, with when; kept until
    /// vaultd exits or the user takes the approval back.
    app_allowed: BTreeMap<String, u64>,
    /// Programs declined in the approval window, and when.
    app_declined: HashMap<String, Instant>,
    /// A breach list a client is streaming in.
    filter_upload: Option<crate::breach::Upload>,
    /// Shared collections, open while the vault is unlocked.
    shared: crate::shared::Shared,
    shared_check: Option<Instant>,
    /// Rate limits for password-reuse checks and page checks, per site.
    reuse_limit: phishing::Limiter,
    check_limit: phishing::Limiter,
    /// Page checks by origin, with when: cleared on every write and lock.
    page_cache: HashMap<String, (Instant, Option<PageWarning>)>,
    /// This device's key (device-management.md 3.1), only while unlocked.
    device_key: Option<DeviceKeyState>,
    /// The "no TPM" event of the device key is logged once per run, not at
    /// every unlock.
    no_tpm_logged: std::cell::Cell<bool>,
    /// This device's tamper-evident activity log (activity-log.md), while
    /// the device key is open.
    log: Option<crate::actlog::LogState>,
    /// Re-auth grants (docs/design/item-reauth.md): when each client's grant
    /// for an item expires. A grant lets that client release that item's
    /// secrets without another check.
    reauth_grants: HashMap<(GrantWho, ItemId), Instant>,
    /// Seconds a re-auth check keeps its grant; 0 asks again every time.
    reauth_secs: u32,
    /// The vault file as this daemon last wrote or read it. The write at
    /// lock is skipped if the file changed behind its back, so a swapped-in
    /// older copy is left for the rollback check to find.
    file_digest: Option<[u8; 32]>,
    /// The new slot of an emergency sheet waiting for confirmation
    /// (emergency-sheet.md 4). Kept across locks, so a
    /// sheet made before a lock can still be confirmed after an unlock;
    /// not kept across a vaultd restart.
    pending_sheet: Option<SlotId>,
}

/// The start of the label of a recovery slot made for an emergency sheet.
const SHEET_LABEL: &str = "Emergency sheet";

fn is_sheet_label(label: &str) -> bool {
    label
        .strip_prefix(SHEET_LABEL)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(": "))
}

/// The unlocked device key, with what is needed to seal it again under a
/// new vault key (after a revoke, or a merge that took a newer key).
struct DeviceKeyState {
    key: DeviceKey,
    /// The vault key epoch the file on disk is sealed under.
    epoch: u64,
    kind: HwKind,
    blob: Vec<u8>,
    hw_secret: Option<ProtectedKey>,
}

/// A locked vault's key kept for quick unlock (format.md section 4.6). The
/// wrap key is protected in memory where the OS can (Windows).
struct Parked {
    key: ParkedKey,
    wrap: ProtectedKey,
    failures: u32,
}

/// Folder sync and what to report about it.
struct SyncState {
    folder: Folder,
    last_sync: Option<u64>,
    error: Option<String>,
    /// The synced copy changed but could not be merged, so it must not be
    /// overwritten yet.
    blocked: bool,
    /// The last write to the synced copy failed (a cloud client may have
    /// held it open); try again at the next check.
    pending: bool,
    conflicts: u64,
    other_copies: BTreeSet<String>,
}

impl SyncState {
    fn new(path: PathBuf) -> SyncState {
        SyncState {
            folder: Folder::new(path),
            last_sync: None,
            error: None,
            blocked: false,
            pending: false,
            conflicts: 0,
            other_copies: BTreeSet::new(),
        }
    }
}

/// Why a synced copy could not be merged when it was re-keyed elsewhere.
const REKEYED: &str = "the synced copy was re-keyed on another device (a factor was revoked there); lock and unlock to merge it";

/// Why the main synced copy was not merged when it uses a revoked key.
const RETIRED: &str = "the synced copy is locked with a vault key that was revoked, so it is an old copy (or was written by someone holding an old factor); it was not merged. If you did not expect this, someone with write access to the folder may have put it there; delete the file from the folder and this device writes its current vault again";

/// Wait after a declined or unanswered prompt before showing another.
const PROMPT_COOLDOWN: Duration = Duration::from_secs(10);

type R<T> = Result<T, String>;

/// Whose re-auth grant it is (docs/design/item-reauth.md 2): a paired client
/// by its token, or `vaultd` itself for the Secret Service and SSH agent.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum GrantWho {
    /// A paired client, by its token.
    Client([u8; 32]),
    /// `vaultd` on behalf of the Secret Service or SSH agent.
    Service,
}

impl GrantWho {
    /// Whose grant a request carries: the caller's token, or `vaultd` itself.
    pub(crate) fn from(token: Option<&ClientToken>) -> GrantWho {
        match token {
            Some(t) => GrantWho::Client(**t),
            None => GrantWho::Service,
        }
    }
}

const QUICK_NOT_NOW: &str = "quick unlock is not available now: unlock with your password \
                             (or another method) first";

/// `pgp::decrypt` or `pgp::unwrap`.
type PgpOpen = fn(&[u8], &[u8]) -> R<Zeroizing<Vec<u8>>>;

/// An OpenPGP key item: title, secret key, confirm flag.
type PgpKey = (String, Zeroizing<Vec<u8>>, bool);

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn e(err: vault_core::Error) -> String {
    err.to_string()
}

/// Limits of the `sends` setting: with these it stays under
/// `vault_core::MAX_SETTING_VALUE`.
const MAX_SEND_RECORDS: usize = 50;
const MAX_SEND_NOTE: usize = 128;
const MAX_SEND_FIELD: usize = 64;

/// Cut `s` to at most `max` bytes, on a character boundary.
fn truncate(s: &mut String, max: usize) {
    let mut n = s.len().min(max);
    while !s.is_char_boundary(n) {
        n -= 1;
    }
    s.truncate(n);
}

/// Check a mailbox access before writing it where `vault-sync` reads it.
/// A 16-byte id in hex, for file names.
fn hex_id(id: &[u8; 16]) -> String {
    use std::fmt::Write;
    id.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

fn check_device(d: &CloudDevice) -> R<()> {
    let hex = |s: &str, n: usize| {
        s.len() == n
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    let token_ok = (43..=128).contains(&d.token.len())
        && d.token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
    // https, or plain http to this computer only (`wrangler dev`, tests).
    let server_ok = ["https://", "http://127.0.0.1:", "http://localhost:"]
        .iter()
        .any(|p| d.server.starts_with(p));
    if !server_ok
        || d.server.contains(char::is_whitespace)
        || !hex(&d.mailbox, 32)
        || !hex(&d.device, 16)
        || !token_ok
    {
        return Err("malformed cloud sync access".into());
    }
    Ok(())
}

/// A credential for one slot, owned so it can be borrowed as [`Unlock`].
enum Cred {
    Password(Secret, Option<HwKey>),
    Recovery(Secret),
}

impl Cred {
    fn as_unlock(&self) -> Unlock<'_> {
        match self {
            Cred::Password(p, hw) => Unlock::Password {
                password: p,
                hw_key: hw.as_ref(),
            },
            Cred::Recovery(c) => Unlock::Recovery { code: c },
        }
    }
}

fn kind(f: &Factor) -> &'static str {
    match f {
        Factor::PasswordOnly => "password",
        Factor::PasswordFido2 { .. } => "fido2",
        Factor::PasswordTpm { .. } => "tpm",
        Factor::Recovery => "recovery",
        _ => "reserved",
    }
}

/// At most this many logins answer a search.
const SEARCH_LIMIT: usize = 50;
/// Password-reuse checks allowed per site and in all per [`LIMIT_WINDOW`],
/// so a page cannot use them to guess at saved passwords, nor use up the
/// checks other sites need.
const REUSE_PER_SITE: usize = 6;
const REUSE_OVERALL: usize = 20;
/// Page checks that are not answered from the cache, per site and in all.
const CHECKS_PER_SITE: usize = 30;
const CHECKS_OVERALL: usize = 120;
const LIMIT_WINDOW: Duration = Duration::from_secs(60);
/// How long a page check is kept (writes and locking clear it sooner).
const PAGE_CACHE_FOR: Duration = Duration::from_secs(30);
const PAGE_CACHE_MAX: usize = 256;

/// What [`Daemon::begin_save_login`] did.
pub enum SaveLogin {
    /// Saved, or nothing to save.
    Done(Response),
    /// A new password for a saved login, or any login from a page that
    /// looks like another saved site: ask first.
    Ask {
        approver: Arc<dyn Approver>,
        client: String,
        /// The saved login to change; `None` adds a new one.
        id: Option<ItemId>,
        item: ItemData,
        /// Title and username, for the window.
        describe: String,
        /// The saved site the page looks like, for the window.
        like: Option<String>,
    },
}

/// Why a passkey request is refused before any security key, Touch ID or
/// Windows Hello is set up. The extension matches "set up".
pub const PASSKEYS_NOT_SET_UP: &str = "passkeys are off until a security key, Touch ID or \
     Windows Hello is set up for the vault";

/// See [`SlotInfo::warning`].
fn slot_warning(f: &Factor) -> Option<String> {
    match f {
        Factor::PasswordTpm { blob, .. } if vault_hw::tpm_blob_is_classical(blob) => {
            Some(vault_hw::OLD_WIN_TPM_SLOT.into())
        }
        _ => None,
    }
}

fn token(rng: &mut OsRandom) -> R<ClientToken> {
    let mut t = Zeroizing::new([0u8; 32]);
    rng.fill(&mut t[..]).map_err(e)?;
    Ok(t)
}

/// The shared collection an item is in (its id and name), or `None` for
/// the person's own vault.
type InCollection = Option<([u8; 16], String)>;

/// Point cloud sync at the `cloud` folder next to the vault when the sync
/// path still names the `cloud` folder of the vault's old place, and the
/// folder came along (its device file is here). That happens when Linux's
/// `vault-setup-user` moves a per-user vault to the system service: the old
/// path is in the person's home, which `vault-<login>` may not open.
fn follow_moved_cloud(store: &Store) {
    let Some(path) = store.sync_path() else {
        return;
    };
    let here = store
        .vault_path()
        .parent()
        .unwrap_or(Path::new("."))
        .join("cloud");
    let Some(dir) = path.parent() else {
        return;
    };
    let cloud_copy = path.file_name() == Some(std::ffi::OsStr::new(CLOUD_COPY_FILE))
        && dir.file_name() == Some(std::ffi::OsStr::new("cloud"));
    if !cloud_copy || dir == here || !here.join(CLOUD_DEVICE_FILE).is_file() {
        return;
    }
    let new = here.join(CLOUD_COPY_FILE);
    match store.set_sync_path(Some(&new)) {
        Ok(()) => eprintln!(
            "vaultd: cloud sync moved with the vault: now {} (was {})",
            new.display(),
            path.display()
        ),
        Err(e) => eprintln!(
            "vaultd: warning: could not point cloud sync at {}: {e}",
            new.display()
        ),
    }
}

impl Daemon {
    pub fn new(store: Store, hw: Hardware, cost: KdfCost, idle: Duration) -> Daemon {
        let device = store.device_id().unwrap_or_else(|err| {
            eprintln!(
                "vaultd: warning: could not keep a device ID ({err}); using one for this run"
            );
            let mut b = [0u8; 8];
            let _ = OsRandom.fill(&mut b);
            u64::from_le_bytes(b)
        });
        follow_moved_cloud(&store);
        let sync = store.sync_path().map(SyncState::new);
        let mut d = Daemon {
            store,
            hw,
            cost,
            idle,
            vault: None,
            last_activity: Instant::now(),
            rollback: false,
            failures: 0,
            next_attempt: None,
            approver: None,
            prompting: false,
            next_prompt: None,
            device,
            sync,
            pending_use: None,
            quick_hours: 0,
            quick_until: None,
            parked: None,
            panic_rx: Default::default(),
            app_allowed: BTreeMap::new(),
            app_declined: HashMap::new(),
            filter_upload: None,
            shared: crate::shared::Shared::new(Path::new(".")),
            shared_check: None,
            reuse_limit: phishing::Limiter::new(REUSE_PER_SITE, REUSE_OVERALL, LIMIT_WINDOW),
            check_limit: phishing::Limiter::new(CHECKS_PER_SITE, CHECKS_OVERALL, LIMIT_WINDOW),
            page_cache: HashMap::new(),
            device_key: None,
            no_tpm_logged: std::cell::Cell::new(false),
            log: None,
            file_digest: None,
            reauth_grants: HashMap::new(),
            reauth_secs: DEFAULT_REAUTH_SECS,
            pending_sheet: None,
        };
        d.shared =
            crate::shared::Shared::new(d.store.vault_path().parent().unwrap_or(Path::new(".")));
        d.quick_hours = d.store.quick_unlock_hours().min(MAX_QUICK_HOURS);
        d.join_from_sync();
        d
    }

    /// Lock if idle for longer than the timeout, and merge the synced copy
    /// if it changed. Called periodically.
    pub fn tick(&mut self) {
        if self.vault.is_some() && self.last_activity.elapsed() >= self.idle {
            self.lock_because(vault_core::actlog::lock_reason::IDLE);
        }
        if self
            .panic_rx
            .last_scan
            .is_none_or(|t| t.elapsed() >= crate::panic::SCAN_EVERY)
        {
            self.panic_rx.last_scan = Some(Instant::now());
            self.scan_signals();
        }
        if self.parked.is_some() && !self.quick_open() {
            self.parked = None;
        }
        self.log_tick();
        if self.vault.is_some()
            && let Some(all) = self.sync.as_mut().and_then(|s| s.folder.due())
        {
            self.sync_now(None, all);
        }
        if self.vault.is_some()
            && self
                .shared_check
                .is_none_or(|t| t.elapsed() >= Duration::from_secs(5))
        {
            self.shared_check = Some(Instant::now());
            self.sync_shared(false);
        }
    }

    /// The person's sharing identity, if they made one.
    fn identity(&self) -> Option<(Identity, String)> {
        let raw = self
            .vault
            .as_ref()?
            .setting(crate::shared::IDENTITY_SETTING)?;
        let s: crate::shared::IdentitySetting = postcard::from_bytes(raw).ok()?;
        Some((Identity::from_seed(s.seed), s.name.clone()))
    }

    /// The shared collections listed in the person's own vault.
    fn joined(&self) -> Vec<crate::shared::Joined> {
        self.vault
            .as_ref()
            .and_then(|v| v.setting(crate::shared::JOINED_SETTING))
            .and_then(|raw| postcard::from_bytes(raw).ok())
            .unwrap_or_default()
    }

    fn set_joined(&mut self, list: &[crate::shared::Joined]) -> R<()> {
        let raw = postcard::to_allocvec(list).map_err(|e| e.to_string())?;
        self.vault()?
            .set_setting(crate::shared::JOINED_SETTING, Some(&raw))
            .map_err(e)?;
        self.save()
    }

    /// Open (or close) shared collections as the person's own vault lists
    /// them, then merge what came from the server.
    fn sync_shared(&mut self, all: bool) {
        let joined = self.joined();
        if joined.is_empty() && self.shared.open.is_empty() {
            return;
        }
        let Some((me, _)) = self.identity() else {
            return;
        };
        self.shared.load(joined, &me);
        self.shared.sync(&me, all);
        for (id, o) in &self.shared.open {
            if let Some(v) = &o.vault {
                let _ = self.store.record_generation(id, v.generation());
            }
        }
    }

    /// Where item `id` lives: `None` for the person's own vault.
    fn place(&mut self, id: &ItemId) -> R<Option<[u8; 16]>> {
        if self.vault()?.item_ids().any(|i| i == id) {
            return Ok(None);
        }
        Ok(self.shared.holder(id))
    }

    fn vault_at(&mut self, place: Option<[u8; 16]>) -> R<&mut Vault> {
        match place {
            None => self.vault(),
            Some(c) => self.shared.vault_mut(&c),
        }
    }

    /// Write the vault an item lives in.
    fn save_at(&mut self, place: Option<[u8; 16]>) -> R<()> {
        self.page_cache.clear();
        match place {
            None => self.save(),
            Some(c) => {
                self.shared.mark_dirty(&c);
                if let Some((me, _)) = self.identity() {
                    self.shared.sync(&me, false);
                }
                // Still unwritten: say why.
                match self
                    .shared
                    .open
                    .get(&c)
                    .filter(|o| o.dirty)
                    .and_then(|o| o.save_error.clone().or_else(|| o.error.clone()))
                {
                    Some(m) => Err(m),
                    None => Ok(()),
                }
            }
        }
    }

    /// On a device with no vault yet, take the synced copy as the vault.
    fn join_from_sync(&mut self) {
        if self.store.exists() {
            return;
        }
        let Some(s) = &mut self.sync else { return };
        let Ok(bytes) = std::fs::read(s.folder.path()) else {
            return;
        };
        let res = ParsedVault::parse(&bytes)
            .map_err(e)
            .and_then(|_| self.store.write(&bytes).map_err(|e| e.to_string()));
        s.error = res
            .err()
            .map(|m| format!("could not copy the synced vault: {m}"));
    }

    /// Merge changed synced copies into the unlocked vault, then write both
    /// files if either is behind. `method`, from an unlock just now, opens a
    /// copy whose vault key was rotated on another device. `all` reads
    /// every copy even if it looks unchanged. Problems are reported in the
    /// status, not returned: syncing never blocks using the vault.
    fn sync_now(&mut self, method: Option<&UnlockMethod>, all: bool) {
        let Ok(write) = self.pull(method, all) else {
            return;
        };
        if write {
            let _ = self.save();
        }
        // A merge may have brought another device's registry record.
        if self.device_key.is_some() {
            self.refresh_standby_keys();
        }
    }

    /// The merge half of [`Self::sync_now`]. Returns whether anything
    /// should be written.
    fn pull(&mut self, method: Option<&UnlockMethod>, all: bool) -> Result<bool, ()> {
        if self.sync.is_none() || self.vault.is_none() {
            return Err(());
        }
        let (Some(mut st), Some(mut v)) = (self.sync.take(), self.vault.take()) else {
            unreachable!("checked above")
        };
        let res = self.pull_into(&mut st, &mut v, method, all);
        if let Err(m) = &res {
            st.error = Some(m.clone());
        }
        self.sync = Some(st);
        self.vault = Some(v);
        res.map_err(|_| ())
    }

    fn pull_into(
        &self,
        st: &mut SyncState,
        v: &mut Vault,
        method: Option<&UnlockMethod>,
        all: bool,
    ) -> R<bool> {
        let mut write = st.pending || !st.folder.exists();
        st.blocked = false;
        st.error = None;
        for c in st.folder.changed(all) {
            let main = st.folder.is_main(&c.path);
            if c.too_big {
                if main {
                    st.blocked = true;
                    return Err(format!(
                        "the synced copy is larger than {} MiB, so it is not a vault file; \
                         not reading it",
                        crate::sync::MAX_COPY_BYTES >> 20
                    ));
                }
                eprintln!(
                    "vaultd: sync: ignoring {} (larger than {} MiB)",
                    c.path.display(),
                    crate::sync::MAX_COPY_BYTES >> 20
                );
                st.folder.mark(c.path, c.stamp);
                continue;
            }
            let parsed = match ParsedVault::parse(&c.bytes) {
                Ok(p) => p,
                // Possibly still being downloaded: look again next time.
                Err(_) if main => {
                    st.blocked = true;
                    return Err("the synced copy is incomplete or damaged; trying again".into());
                }
                Err(_) => continue,
            };
            if parsed.vault_id() != v.vault_id() {
                if main {
                    st.blocked = true;
                    return Err("the synced copy is a different vault".into());
                }
                st.folder.mark(c.path, c.stamp);
                continue;
            }
            let theirs = match parsed.open_with(v) {
                Ok(t) => t,
                Err(vault_core::Error::DifferentKey) => {
                    let opened = method.map(|m| self.open_parsed(&parsed, m).map_err(|(m, _)| m));
                    match opened {
                        Some(Ok(t)) => t,
                        Some(Err(m)) if main => {
                            st.blocked = true;
                            return Err(format!("{REKEYED} ({m})"));
                        }
                        None if main => {
                            st.blocked = true;
                            return Err(REKEYED.into());
                        }
                        _ => continue,
                    }
                }
                Err(err) if main => {
                    st.blocked = true;
                    return Err(format!("could not open the synced copy: {err}"));
                }
                Err(_) => continue,
            };
            let r = match v.merge(&mut OsRandom, &theirs, &ItemMerge) {
                Ok(r) => r,
                // An old copy, under a key a revoke retired: not news, and
                // not merged. Say so rather than retry it every few seconds.
                Err(vault_core::Error::RetiredKey) => {
                    eprintln!(
                        "vaultd: sync: ignoring {}: it is locked with a vault key that was revoked",
                        c.path.display()
                    );
                    if main {
                        st.blocked = true;
                        return Err(RETIRED.into());
                    }
                    st.folder.mark(c.path, c.stamp);
                    continue;
                }
                Err(err) => return Err(e(err)),
            };
            if r.changed() {
                // The file on disk is still the state before this merge.
                let _ = self.store.snapshot("merge");
            }
            st.conflicts += r.conflicts as u64;
            write |= r.changed() || (main && r.other_behind);
            if !main {
                st.other_copies.insert(
                    c.path
                        .file_name()
                        .map_or_else(String::new, |n| n.to_string_lossy().into_owned()),
                );
            }
            if r.rekeyed {
                eprintln!(
                    "vaultd: took the vault key rotated on another device; {} slot(s) of this copy were dropped",
                    r.slots_dropped.len()
                );
            }
            st.folder.mark(c.path, c.stamp);
        }
        st.last_sync = Some(now());
        Ok(write)
    }

    /// Drop the vault and its keys. With quick unlock on and its window
    /// open, keep the vault key wrapped under a fresh random key first.
    pub fn lock(&mut self) {
        // The log goes into the vault with a last write (activity-log.md 3.2).
        if self.log_unwritten()
            && self.file_digest.is_some()
            && self.file_digest == self.store.file_digest()
        {
            let _ = self.save();
        }
        self.log = None;
        self.device_key = None;
        self.shared.open.clear();
        self.page_cache.clear();
        // Locking ends every re-auth grant (item-reauth.md 2).
        self.reauth_grants.clear();
        let Some(v) = self.vault.take() else {
            return;
        };
        if self.hw.presence.is_none() || !self.quick_open() {
            return;
        }
        let mut wrap = Zeroizing::new([0u8; 32]);
        if OsRandom.fill(&mut wrap[..]).is_err() {
            return;
        }
        if let Ok(key) = v.park(&HwKey::new(*wrap), &mut OsRandom) {
            self.parked = Some(Parked {
                key,
                wrap: ProtectedKey::from_ref(&wrap),
                failures: 0,
            });
        }
    }

    /// Lock, and forget the quick unlock key too. Goes through
    /// [`Self::lock`], so the log is written and dropped with the device key
    /// (later failed unlocks become signed pending notes).
    pub fn lock_fully(&mut self) {
        self.lock();
        self.vault = None;
        self.parked = None;
        self.quick_until = None;
    }

    /// Whether quick unlock is on and within its window.
    fn quick_open(&self) -> bool {
        self.quick_hours > 0 && self.quick_until.is_some_and(|t| SystemTime::now() < t)
    }

    /// Start a quick unlock: check it may happen now and hand back the
    /// presence check to run. The caller runs it without holding the daemon
    /// lock, so other requests are served while the Windows Hello or Touch ID
    /// prompt is open, then passes the verdict to [`Daemon::end_quick_unlock`].
    /// `None`: the vault is already open, nothing to ask.
    pub fn begin_quick_unlock(
        &mut self,
        token: Option<&ClientToken>,
    ) -> R<Option<Arc<dyn vault_hw::Presence>>> {
        let t = token.ok_or("this client is not paired; run `vault pair`")?;
        self.store
            .client_scope(t)
            .ok_or("unknown client token; pair again")?;
        self.last_activity = Instant::now();
        if self.vault.is_some() {
            return Ok(None);
        }
        if self.parked.is_none() || !self.quick_open() {
            self.parked = None;
            return Err(QUICK_NOT_NOW.into());
        }
        self.hw
            .presence
            .clone()
            .map(Some)
            .ok_or(QUICK_NOT_NOW.into())
    }

    /// Finish a quick unlock with the presence check's verdict.
    pub fn end_quick_unlock(&mut self, verdict: Result<(), String>) -> Response {
        match self.finish_quick_unlock(verdict) {
            Ok(r) => r,
            Err(m) => Response::Error(m),
        }
    }

    fn finish_quick_unlock(&mut self, verdict: Result<(), String>) -> R<Response> {
        if self.vault.is_some() {
            // Opened another way while the prompt was up.
            return Ok(Response::Ok);
        }
        let mut v = self.quick_unlock(verdict)?;
        v.set_device(self.device);
        self.vault = Some(v);
        // The prompt may have stayed open for a long time.
        self.last_activity = Instant::now();
        self.enrol_device();
        let pre = self.pre_merge_mirror_key();
        self.sync_now(None, true);
        self.sync_shared(true);
        self.reseal_device_key();
        if let Err(err) = self.publish_device_record(None) {
            eprintln!("vaultd: could not update this device's registry entry: {err}");
        }
        self.file_digest = self.store.file_digest();
        self.init_log(pre);
        self.log_code(
            vault_core::actlog::event::UNLOCK,
            true,
            None,
            "",
            &[vault_core::actlog::factor::QUICK],
        );
        self.refresh_standby_keys();
        Ok(Response::Ok)
    }

    /// Re-open the parked vault after Windows Hello or Touch ID confirmed
    /// the user (`verdict`).
    fn quick_unlock(&mut self, verdict: Result<(), String>) -> R<Vault> {
        const NOT_NOW: &str = QUICK_NOT_NOW;
        if self.parked.is_none() || !self.quick_open() {
            self.parked = None;
            return Err(NOT_NOW.into());
        }
        if let Err(m) = verdict {
            if let Ok(b) = self.store.read()
                && let Ok(p) = ParsedVault::parse(&b)
            {
                self.note_failed_unlock(vault_core::actlog::factor::QUICK, p.vault_id());
            }
            let p = self.parked.as_mut().ok_or(NOT_NOW)?;
            p.failures += 1;
            if p.failures >= QUICK_ATTEMPTS {
                self.parked = None;
                return Err(format!(
                    "{m}; quick unlock is off until you unlock with your password"
                ));
            }
            return Err(m);
        }
        let bytes = self
            .store
            .read()
            .map_err(|_| "no vault; run `vault init`")?;
        let parsed = ParsedVault::parse(&bytes).map_err(e)?;
        let p = self.parked.as_mut().ok_or(NOT_NOW)?;
        let opened = p.wrap.with(|w| parsed.resume(&p.key, w));
        match opened {
            Ok(v) => {
                self.parked = None;
                self.check_rollback(&v);
                Ok(v)
            }
            Err(err) => {
                // The key was rotated (a revoke synced in) or the file was
                // replaced: a full unlock is needed.
                self.parked = None;
                Err(format!("{}; unlock with your password", e(err)))
            }
        }
    }

    fn set_quick_unlock(&mut self, hours: u32) -> R<Response> {
        if let Some(hello) = self.quick_unlock_check(hours)? {
            hello.check_available()?;
            hello.verify(QUICK_ON_MESSAGE)?;
        }
        self.apply_quick_unlock(hours)
    }

    /// The presence check that turning quick unlock on for `hours` needs,
    /// or `None` to turn it off.
    fn quick_unlock_check(&self, hours: u32) -> R<Option<Arc<dyn vault_hw::Presence>>> {
        if hours > MAX_QUICK_HOURS {
            return Err(format!(
                "quick unlock lasts at most {MAX_QUICK_HOURS} hours after a full unlock"
            ));
        }
        if hours == 0 {
            return Ok(None);
        }
        self.hw.presence.clone().map(Some).ok_or_else(|| {
            "quick unlock needs Windows Hello, Touch ID or (on Linux) polkit, which this \
             system does not have"
                .into()
        })
    }

    /// Start turning quick unlock on or off for the client `token`: check
    /// the request and hand back the presence check to run, as
    /// [`Daemon::begin_quick_unlock`] does, so the prompt is open without
    /// the daemon lock. `None`: nothing to ask (turning it off).
    pub fn begin_set_quick_unlock(
        &mut self,
        token: Option<&ClientToken>,
        hours: u32,
    ) -> R<Option<Arc<dyn vault_hw::Presence>>> {
        self.full_client(token)?;
        self.quick_unlock_check(hours)
    }

    /// Finish turning quick unlock on or off with the presence check's
    /// verdict. The client and the open vault are checked again: the vault
    /// may have locked while the prompt was open.
    pub fn end_set_quick_unlock(
        &mut self,
        token: Option<&ClientToken>,
        hours: u32,
        verdict: Result<(), String>,
    ) -> Response {
        let r = verdict
            .and_then(|()| self.full_client(token))
            .and_then(|()| self.apply_quick_unlock(hours));
        match r {
            Ok(r) => r,
            Err(m) => Response::Error(m),
        }
    }

    fn apply_quick_unlock(&mut self, hours: u32) -> R<Response> {
        self.store
            .set_quick_unlock_hours(hours)
            .map_err(|e| e.to_string())?;
        self.quick_hours = hours;
        // The window counts from now, for the unlock that is open.
        self.quick_until = (hours > 0 && self.vault.is_some())
            .then(|| SystemTime::now() + Duration::from_secs(u64::from(hours) * 3600));
        if hours == 0 {
            self.parked = None;
        }
        Ok(Response::Status(self.status()))
    }

    /// Let clients pair by asking the user through `approver`.
    pub fn set_approver(&mut self, approver: Arc<dyn Approver>) {
        self.approver = Some(approver);
    }

    /// The key use the last response depends on approval for, if any.
    pub fn take_pending_use(&mut self) -> Option<(String, String)> {
        self.pending_use.take()
    }

    /// An item's OpenPGP key: its title, secret key and confirm flag.
    fn pgp_key(&mut self, id: &ItemId) -> R<PgpKey> {
        let it = self.item(id)?;
        match &it.key {
            Some(KeyData::OpenPgp { tsk, confirm }) => {
                Ok((it.title.clone(), Zeroizing::new(tsk.clone()), *confirm))
            }
            _ => Err(format!("\u{201c}{}\u{201d} has no OpenPGP key", it.title)),
        }
    }

    /// Decrypt (`pgp::decrypt`) or unwrap (`pgp::unwrap`) a message with
    /// whichever vault key it is for.
    fn pgp_open(
        &mut self,
        who: GrantWho,
        message: &[u8],
        open: PgpOpen,
    ) -> Result<Response, String> {
        // Decrypting may use any OpenPGP key: check each "ask again" key item
        // (item-reauth.md 5.4).
        for (id, it) in self.items_where(|it| matches!(&it.key, Some(KeyData::OpenPgp { .. })))? {
            self.ensure_reauth(who, id, &it, "decrypt with one of its keys")?;
        }
        for (title, tsk, confirm) in self.pgp_keys()? {
            if let Ok(plaintext) = open(&tsk, message) {
                self.needs_approval(confirm, &title, "decrypt an OpenPGP message");
                return Ok(Response::Decrypted {
                    plaintext,
                    key: title,
                });
            }
        }
        Err("no OpenPGP key in the vault can decrypt this message".into())
    }

    /// All OpenPGP keys in the vault, as `pgp_key` returns them, those that
    /// need no approval first.
    fn pgp_keys(&mut self) -> R<Vec<PgpKey>> {
        let ids: Vec<ItemId> = self.vault()?.item_ids().copied().collect();
        let mut out = Vec::new();
        for id in ids {
            if let Ok(k) = self.pgp_key(&id) {
                out.push(k);
            }
        }
        out.sort_by_key(|k| k.2);
        Ok(out)
    }

    /// Record that the response depends on the user approving this use.
    fn needs_approval(&mut self, confirm: bool, title: &str, purpose: &str) {
        if confirm {
            self.pending_use = Some((title.to_owned(), purpose.to_owned()));
        }
    }

    /// Set the re-auth window in seconds (docs/design/item-reauth.md): how
    /// long a check keeps its grant. Clamped to [`MAX_REAUTH_SECS`]; 0 asks
    /// again every time.
    pub fn set_reauth_window(&mut self, secs: u32) {
        self.reauth_secs = secs.min(MAX_REAUTH_SECS);
        // Grants were made under the old window: drop them, so the new
        // length applies at once (0 asks every time).
        self.reauth_grants.clear();
    }

    /// The re-auth window in seconds (see [`Self::set_reauth_window`]).
    pub fn reauth_window(&self) -> u32 {
        self.reauth_secs
    }

    /// The factors this vault can check a re-auth with, for the window, in
    /// the order they are offered (item-reauth.md 2).
    fn reauth_factors(&self) -> Vec<ReauthFactor> {
        let mut out = Vec::new();
        for f in self.slot_factors() {
            match f {
                Factor::PasswordOnly => out.push(ReauthFactor::Password),
                Factor::PasswordFido2 { .. } => out.push(ReauthFactor::SecurityKey),
                Factor::PasswordTpm { .. } => out.push(ReauthFactor::Tpm),
                Factor::Recovery => out.push(ReauthFactor::Recovery),
                // Reserved variants: no method opens them yet.
                _ => {}
            }
        }
        out.dedup();
        if self.hw.presence.is_some() {
            out.push(ReauthFactor::Presence);
        }
        out
    }

    /// Give `who` a re-auth grant for `id` (item-reauth.md 2).
    fn grant(&mut self, who: GrantWho, id: ItemId) {
        if self.reauth_secs > 0 {
            self.reauth_grants.insert(
                (who, id),
                Instant::now() + Duration::from_secs(u64::from(self.reauth_secs)),
            );
        }
    }

    /// Check "Ask again" (docs/design/item-reauth.md): an item marked for it
    /// releases its secrets only within a grant for this client, or after a
    /// fresh check in the approval window. `what` names what is released, for
    /// the window's question.
    /// [`Self::ensure_reauth`] for filling into a page or form, which always
    /// asks, even within a grant (item-reauth.md 5.4).
    pub(crate) fn ensure_reauth_fill(
        &mut self,
        who: GrantWho,
        id: ItemId,
        item: &ItemData,
        what: &str,
    ) -> R<()> {
        self.reauth_grants.remove(&(who, id));
        self.ensure_reauth(who, id, item, what)
    }

    pub(crate) fn ensure_reauth(
        &mut self,
        who: GrantWho,
        id: ItemId,
        item: &ItemData,
        what: &str,
    ) -> R<()> {
        if !item.reauth() {
            return Ok(());
        }
        let key = (who, id);
        if self
            .reauth_grants
            .get(&key)
            .is_some_and(|t| *t > Instant::now())
        {
            return Ok(());
        }
        let approver = self.approver.clone().ok_or_else(|| {
            format!(
                "\u{201c}{}\u{201d} asks to be checked again, but vaultd cannot show its window",
                item.title
            )
        })?;
        let prompt = ReauthPrompt {
            item: item.title.clone(),
            what: what.to_owned(),
            factors: self.reauth_factors(),
            program: None,
        };
        let method = approver.reauth(&prompt)?;
        self.verify_reauth(&method, &item.title)?;
        self.grant(who, id);
        Ok(())
    }

    /// Prove a re-auth check: Windows Hello or Touch ID verifies in place,
    /// anything else proves it the way an unlock would (item-reauth.md 5.4).
    fn verify_reauth(&mut self, method: &UnlockMethod, title: &str) -> R<()> {
        match method {
            UnlockMethod::Hello => {
                let presence = self
                    .hw
                    .presence
                    .clone()
                    .ok_or("Windows Hello or Touch ID is not set up")?;
                presence.verify(&format!("Show {title}?"))?;
            }
            m => {
                let bytes = self
                    .store
                    .read()
                    .map_err(|_| "no vault; run `vault init`".to_string())?;
                let parsed = ParsedVault::parse(&bytes)
                    .map_err(|e| format!("cannot read the vault: {e}"))?;
                self.open_parsed(&parsed, m)
                    .map(|_| ())
                    .map_err(|(msg, _)| msg)?;
            }
        }
        Ok(())
    }

    /// `pgp_key` for an "ask again" item: check first (item-reauth.md 5.4).
    fn pgp_key_checked(&mut self, who: GrantWho, id: &ItemId, what: &str) -> R<PgpKey> {
        let it = self.item(id)?;
        self.ensure_reauth(who, *id, &it, what)?;
        self.pgp_key(id)
    }

    /// The approval window, for key-use prompts.
    pub fn approver(&self) -> Option<Arc<dyn Approver>> {
        self.approver.clone()
    }

    /// SSH keys the agent may offer: none while locked.
    pub fn ssh_identities(&mut self) -> Vec<ssh::Identity> {
        let Some(v) = self.vault.as_ref() else {
            return Vec::new();
        };
        let ids: Vec<ItemId> = v.item_ids().copied().collect();
        let mut out = Vec::new();
        for id in ids {
            let Ok(it) = self.item(&id) else { continue };
            if let Some(KeyData::Ssh { openssh, confirm }) = &it.key
                && let Ok(blob) = ssh::public_blob(openssh)
            {
                out.push(ssh::Identity {
                    id,
                    title: it.title.clone(),
                    blob,
                    confirm: *confirm,
                });
            }
        }
        out.sort_by_key(|i| i.title.to_lowercase());
        out
    }

    /// Sign with the SSH key of item `id`, if it is still the key with
    /// public blob `blob` (the vault may have changed during a prompt).
    pub fn ssh_sign(&mut self, id: &ItemId, blob: &[u8], data: &[u8]) -> R<Vec<u8>> {
        let item = self.item(id)?;
        // "Ask again" items are checked before the agent signs with them
        // (item-reauth.md 5.4).
        self.ensure_reauth(GrantWho::Service, *id, &item, "sign with the SSH agent")?;
        match &item.key {
            Some(KeyData::Ssh { openssh, .. }) if ssh::public_blob(openssh)? == blob => {
                let signed = ssh::sign(openssh, data);
                self.store
                    .log_activity("ssh-sign", "ssh agent", signed.is_ok());
                signed
            }
            _ => Err("that key is no longer in the vault".into()),
        }
    }

    /// Check that `token` belongs to a client paired for everything, and
    /// that the vault is unlocked.
    pub fn full_client(&mut self, token: Option<&ClientToken>) -> R<()> {
        let t = token.ok_or("this client is not paired; run `vault pair`")?;
        match self.store.client_scope(t) {
            Some(ClientScope::Full) => {}
            Some(_) => return Err("not allowed for an autofill client".into()),
            None => return Err("unknown client token; pair again".into()),
        }
        self.last_activity = Instant::now();
        self.vault().map(|_| ())
    }

    /// Whether the vault is unlocked.
    pub fn is_unlocked(&self) -> bool {
        self.vault.is_some()
    }

    /// Every item `keep` selects, with its ID. Fails while locked. Does not
    /// count as activity: an application polling the Secret Service must
    /// not keep the vault unlocked.
    pub fn items_where(&mut self, keep: impl Fn(&ItemData) -> bool) -> R<Vec<(ItemId, ItemData)>> {
        let ids: Vec<ItemId> = self.vault()?.item_ids().copied().collect();
        let mut out = Vec::new();
        for id in ids {
            let Ok(it) = self.item(&id) else { continue };
            if keep(&it) {
                out.push((id, it));
            }
        }
        Ok(out)
    }

    /// Save `item` under `id`, or as a new item, and write the vault. Keeps
    /// an edited item's key and creation time; a new item gets no key.
    pub fn put_item(&mut self, id: Option<ItemId>, mut item: ItemData) -> R<ItemId> {
        let t = now();
        let id = match id {
            Some(id) => {
                let old = self.item(&id)?;
                if (old.kind == ItemKind::Passkey) != (item.kind == ItemKind::Passkey) {
                    return Err("a passkey cannot become another kind of item".into());
                }
                item.created = old.created;
                item.key = old.key.clone();
                item.carry_over(&old, t);
                if item.fields.iter().any(|f| f.name == "Secret Service") {
                    // Apps change their secrets often; no history for those.
                    item.fields
                        .retain(|f| !f.name.starts_with(vault_core::item::HISTORY_PREFIX));
                }
                id
            }
            None => {
                if item.kind == ItemKind::Passkey {
                    return Err("a website makes a passkey; it cannot be typed in".into());
                }
                item.created = t;
                item.key = None;
                // A new item starts with no trash mark or history of its own.
                item.fields.retain(|f| !ItemData::is_reserved_field(f));
                self.vault()?.new_item_id(&mut OsRandom).map_err(e)?
            }
        };
        item.modified = t;
        item.normalize();
        let place = self.place(&id)?;
        self.vault_at(place)?
            .put_item(&mut OsRandom, &id, &item.to_bytes())
            .map_err(e)?;
        self.save_at(place)?;
        Ok(id)
    }

    /// Delete item `id` for good, with no stop in the trash. For items that
    /// are not the user's own, such as app passwords.
    pub fn delete_item_for_good(&mut self, id: &ItemId) -> R<()> {
        let place = self.place(id)?;
        self.vault_at(place)?.remove_item(id).map_err(e)?;
        self.save_at(place)
    }

    /// Delete item `id`: into the trash for 30 days first, and for good if
    /// it is already there. Writes the vault.
    pub fn delete_item(&mut self, id: &ItemId) -> R<()> {
        let mut item = self.raw_item(id)?;
        if item.trashed_at().is_some() {
            return self.delete_item_for_good(id);
        }
        item.set_trashed(Some(now()));
        self.write_item(id, &item)
    }

    /// Claim the prompt to ask about an application using the Secret
    /// Service. Finish with [`Self::end_app_prompt`].
    pub fn begin_app_prompt(&mut self) -> R<Arc<dyn Approver>> {
        self.claim_prompt(
            "vaultd cannot show the approval window, so no application can use the Secret Service",
        )
    }

    /// Release the prompt from [`Self::begin_app_prompt`], and remember
    /// the answer for `program`. An unknown program is allowed this once only.
    pub fn end_app_prompt(&mut self, program: Option<&str>, answer: &Result<bool, String>) {
        self.finish_prompt(answer);
        if let Some(p) = program {
            match answer {
                Ok(true) => {
                    self.app_declined.remove(p);
                    self.app_allowed.insert(p.to_owned(), now());
                }
                Ok(false) => {
                    self.app_declined.insert(p.to_owned(), Instant::now());
                }
                Err(_) => {}
            }
        }
    }

    /// Whether `program` may use the Secret Service without asking.
    pub fn app_allowed(&self, program: &str) -> bool {
        self.app_allowed.contains_key(program)
    }

    /// Whether `program` was declined in the approval window within `hold`.
    pub fn app_declined(&self, program: &str, hold: Duration) -> bool {
        self.app_declined
            .get(program)
            .is_some_and(|t| t.elapsed() < hold)
    }

    /// Claim the one prompt that may be open at a time. The caller asks
    /// without holding the daemon lock, then calls [`Self::finish_prompt`].
    fn claim_prompt(&mut self, cannot: &str) -> R<Arc<dyn Approver>> {
        let a = self.approver.clone().ok_or(cannot)?;
        if self.prompting {
            return Err("another request is waiting for your approval".into());
        }
        if self.next_prompt.is_some_and(|t| Instant::now() < t) {
            return Err("a request was just declined; try again in a few seconds".into());
        }
        self.prompting = true;
        Ok(a)
    }

    /// Release the prompt; anything but an approval holds off the next one.
    fn finish_prompt(&mut self, answer: &Result<bool, String>) {
        self.prompting = false;
        if !matches!(answer, Ok(true)) {
            self.next_prompt = Some(Instant::now() + PROMPT_COOLDOWN);
        }
    }

    /// Claim the prompt for pairing. Finish with [`Self::end_prompt`].
    pub fn begin_prompt(&mut self) -> R<Arc<dyn Approver>> {
        if !self.store.exists() {
            return Err("no vault exists yet".into());
        }
        self.claim_prompt(
            "this daemon cannot show an approval prompt; pair by proving an unlock method instead",
        )
    }

    /// Finish a prompt from [`Self::begin_prompt`]: pair if approved.
    pub fn end_prompt(&mut self, prompt: &PairPrompt, answer: Result<bool, String>) -> Response {
        self.finish_prompt(&answer);
        let r = match answer {
            Ok(true) => token(&mut OsRandom).and_then(|t| {
                self.store
                    .add_client(&prompt.client_name, prompt.scope, &t)
                    .map_err(|e| e.to_string())?;
                Ok(Response::Paired { token: t })
            }),
            Ok(false) => Err("pairing was declined".into()),
            Err(m) => Err(format!("could not show the approval prompt: {m}")),
        };
        r.unwrap_or_else(Response::Error)
    }

    /// Start releasing a card for filling: check the client and the page,
    /// then claim the prompt. Returns the approver, the client's name and
    /// the card. Finish with [`Self::end_card_fill`].
    pub fn begin_card_fill(
        &mut self,
        token: Option<&ClientToken>,
        id: &ItemId,
        origin: &str,
    ) -> R<(Arc<dyn Approver>, String, ItemData)> {
        let t = token.ok_or("this client is not paired; run `vault pair`")?;
        let (name, _) = self
            .store
            .client(t)
            .ok_or("unknown client token; pair again")?;
        self.last_activity = Instant::now();
        form_origin(origin)?;
        let item = self.item(id)?;
        if item.kind != ItemKind::Card {
            return Err("that item is not a card".into());
        }
        // An "ask again" card is checked before its secrets leave (item-reauth.md 5.4).
        self.ensure_reauth_fill(GrantWho::from(token), *id, &item, "fill the card")?;
        let a = self.claim_prompt(
            "filling a card needs vaultd's confirmation window, which this daemon cannot show",
        )?;
        Ok((a, name, item.for_form_fill()))
    }

    /// Finish [`Self::begin_card_fill`]: release the card if approved.
    pub fn end_card_fill(
        &mut self,
        id: ItemId,
        item: ItemData,
        answer: Result<bool, String>,
    ) -> Response {
        self.finish_prompt(&answer);
        match answer {
            Ok(true) if self.vault.is_some() => Response::Item { id, item },
            Ok(true) => Response::Error("the vault was locked while you were asked".into()),
            Ok(false) => Response::Error("filling the card was declined".into()),
            Err(m) => Response::Error(format!("could not show the confirmation window: {m}")),
        }
    }

    /// Check a request to fill a login saved for another website, and claim
    /// the window to ask in. Finish with [`Self::end_login_elsewhere`].
    pub fn begin_login_elsewhere(
        &mut self,
        token: Option<&ClientToken>,
        id: &ItemId,
        origin: &str,
    ) -> R<(Arc<dyn Approver>, String, ItemData)> {
        let t = token.ok_or("this client is not paired; run `vault pair`")?;
        let (name, _) = self
            .store
            .client(t)
            .ok_or("unknown client token; pair again")?;
        self.last_activity = Instant::now();
        https_page(
            origin,
            "logins from other websites are filled only on https pages",
        )?;
        let item = self.item(id)?;
        if item.kind != ItemKind::Login {
            return Err("that item is not a login".into());
        }
        // Never on a lookalike, an IP address or plain http: the window
        // would ask the user to approve the very fill phishing wants.
        if let Some(w) = self.page_warning(origin)? {
            return Err(refusal(&w));
        }
        let a = self.claim_prompt(
            "filling a login on another website needs vaultd's confirmation window, which \
             this daemon cannot show",
        )?;
        // Only what a login form needs.
        let mut out = ItemData::new(ItemKind::Login, item.title.clone());
        out.username = item.username.clone();
        out.password = item.password.clone();
        Ok((a, name, out))
    }

    /// Finish [`Self::begin_login_elsewhere`]: release it if approved.
    pub fn end_login_elsewhere(
        &mut self,
        id: ItemId,
        item: ItemData,
        answer: Result<bool, String>,
    ) -> Response {
        self.finish_prompt(&answer);
        match answer {
            Ok(true) if self.vault.is_some() => Response::Item { id, item },
            Ok(true) => Response::Error("the vault was locked while you were asked".into()),
            Ok(false) => Response::Error("filling the login was declined".into()),
            Err(m) => Response::Error(format!("could not show the confirmation window: {m}")),
        }
    }

    /// Save a login a page signed up with or changed a password on. A new
    /// one is added at once; a changed password needs the user's yes, so
    /// this then claims the window. Finish that with [`Self::end_save_login`].
    pub fn begin_save_login(
        &mut self,
        token: Option<&ClientToken>,
        origin: &str,
        title: &str,
        username: &str,
        secret: Secret,
    ) -> R<SaveLogin> {
        let t = token.ok_or("this client is not paired; run `vault pair`")?;
        let (name, _) = self
            .store
            .client(t)
            .ok_or("unknown client token; pair again")?;
        self.last_activity = Instant::now();
        https_page(origin, "logins are saved only from https pages")?;
        if secret.is_empty() {
            return Err("there is no password to save".into());
        }
        // A page that looks like another saved site never gets a login
        // saved (and so trusted) without the user's yes in the window,
        // which names both sites.
        let like = match self.page_warning(origin)? {
            Some(PageWarning::Lookalike { saved, .. }) => Some(saved),
            _ => None,
        };
        let saved: Vec<(ItemId, ItemData)> = self.items_where(|it| {
            it.kind == ItemKind::Login
                && it.username == username
                && it.urls.iter().any(|u| may_fill(u, origin))
        })?;
        if saved.iter().any(|(_, it)| it.password == *secret) {
            return Ok(SaveLogin::Done(Response::Ok));
        }
        if let Some((id, old)) = saved.into_iter().next() {
            let a = self.claim_prompt(
                "changing a saved password needs vaultd's confirmation window, which this \
                 daemon cannot show",
            )?;
            let describe = if old.username.is_empty() {
                format!("\u{201c}{}\u{201d}", old.title)
            } else {
                format!("\u{201c}{}\u{201d} ({})", old.title, old.username)
            };
            let mut new = old;
            new.password = secret.to_string();
            return Ok(SaveLogin::Ask {
                approver: a,
                client: name,
                id: Some(id),
                item: new,
                describe,
                like,
            });
        }
        let title = title.trim();
        let host = origin.split_once("://").map_or(origin, |(_, h)| h);
        let mut item = ItemData::new(
            ItemKind::Login,
            if title.is_empty() { host } else { title }
                .chars()
                .take(100)
                .collect::<String>(),
        );
        item.username = username.to_owned();
        item.password = secret.to_string();
        item.urls = vec![vault_core::item::UrlEntry {
            url: origin.to_owned(),
            mode: vault_core::origin::MatchMode::Origin,
            // Only `localhost` gets this far over plain http.
            allow_http: origin.starts_with("http://"),
        }];
        if like.is_some() {
            let a = self.claim_prompt(
                "saving a login on a site that looks like another saved one needs vaultd's \
                 confirmation window, which this daemon cannot show",
            )?;
            let describe = if item.username.is_empty() {
                format!("\u{201c}{}\u{201d}", item.title)
            } else {
                format!("\u{201c}{}\u{201d} ({})", item.title, item.username)
            };
            return Ok(SaveLogin::Ask {
                approver: a,
                client: name,
                id: None,
                item,
                describe,
                like,
            });
        }
        let id = self.put_item(None, item)?;
        Ok(SaveLogin::Done(Response::ItemSaved { id }))
    }

    /// Finish [`Self::begin_save_login`]'s question: change the password if
    /// the user said yes.
    pub fn end_save_login(
        &mut self,
        id: Option<ItemId>,
        item: ItemData,
        answer: Result<bool, String>,
    ) -> Response {
        self.finish_prompt(&answer);
        match answer {
            Ok(true) if self.vault.is_some() => match self.put_item(id, item) {
                Ok(id) => Response::ItemSaved { id },
                Err(m) => Response::Error(m),
            },
            Ok(true) => Response::Error("the vault was locked while you were asked".into()),
            Ok(false) if id.is_none() => Response::Error("the login was not saved".into()),
            Ok(false) => Response::Error("the password was not changed".into()),
            Err(m) => Response::Error(format!("could not show the confirmation window: {m}")),
        }
    }

    /// The factors of the vault's slots, from the header while locked.
    fn slot_factors(&self) -> Vec<Factor> {
        match &self.vault {
            Some(v) => v.slots().map(|m| m.factor.clone()).collect(),
            None => self
                .store
                .read()
                .ok()
                .and_then(|b| ParsedVault::parse(&b).ok())
                .map(|p| p.slots().map(|m| m.factor.clone()).collect())
                .unwrap_or_default(),
        }
    }

    /// Whether passkeys may be kept in the vault: it has a security key (or
    /// phone passkey) slot, or, on Windows and macOS, quick unlock with
    /// Windows Hello or Touch ID is on. Linux's polkit check does not count:
    /// it is not tied to the vault's keys (docs/passkeys.md).
    pub fn passkeys_ready(&self) -> bool {
        let os = cfg!(any(windows, target_os = "macos"))
            && self.hw.presence.is_some()
            && self.quick_hours > 0;
        os || self
            .slot_factors()
            .iter()
            .any(|f| matches!(f, Factor::PasswordFido2 { .. }))
    }

    /// Before a passkey request: `Some` window to unlock in while the vault
    /// is locked, `None` when it is open. Finish a window with
    /// [`Self::end_passkey_unlock`].
    pub fn begin_passkey_unlock(
        &mut self,
        token: Option<&ClientToken>,
    ) -> R<Option<Arc<dyn Approver>>> {
        let t = token.ok_or("this client is not paired; run `vault pair`")?;
        self.store
            .client(t)
            .ok_or("unknown client token; pair again")?;
        if !self.passkeys_ready() {
            return Err(PASSKEYS_NOT_SET_UP.into());
        }
        if self.vault.is_some() {
            return Ok(None);
        }
        self.claim_prompt(
            "passkeys need vaultd's confirmation window, which this daemon cannot show",
        )
        .map(Some)
    }

    /// Release the window from [`Self::begin_passkey_unlock`] unused: the
    /// vault was opened another way.
    pub fn release_passkey_unlock(&mut self) {
        self.finish_prompt(&Ok(true));
    }

    /// Unlock with what was typed in the window from
    /// [`Self::begin_passkey_unlock`]. `Ok(Some(_))`: the user chose not to.
    pub fn end_passkey_unlock(
        &mut self,
        token: Option<&ClientToken>,
        answer: Result<PasskeyAnswer, String>,
    ) -> R<Option<PasskeyRefusal>> {
        self.finish_prompt(&match &answer {
            Ok(PasskeyAnswer::Deny) => Ok(false),
            Ok(_) => Ok(true),
            Err(m) => Err(m.clone()),
        });
        let typed = match answer.map_err(|m| format!("could not show the unlock window: {m}"))? {
            PasskeyAnswer::Deny => return Ok(Some(PasskeyRefusal::Declined)),
            PasskeyAnswer::Elsewhere => return Ok(Some(PasskeyRefusal::Elsewhere)),
            PasskeyAnswer::Allow { typed, .. } => typed.ok_or("type your master password")?,
        };
        if self.vault.is_some() {
            // Opened another way while the window was up.
            return Ok(None);
        }
        let factors = self.slot_factors();
        let method = if factors.contains(&Factor::PasswordOnly) {
            UnlockMethod::Password { password: typed }
        } else if factors.iter().any(|f| {
            matches!(
                f,
                Factor::PasswordFido2 {
                    require_uv: false,
                    ..
                }
            )
        }) {
            // The security key is touched when it blinks.
            UnlockMethod::Fido2 {
                password: typed,
                pin: None,
            }
        } else {
            return Err(
                "unlock Secret Vault in the desktop app (this vault needs more than \
                 the master password), then try again"
                    .into(),
            );
        };
        match self.handle(Envelope {
            token: token.cloned(),
            request: Request::Unlock { method },
        }) {
            Response::Error(m) => Err(m),
            _ => Ok(None),
        }
    }

    /// Check a passkey request and decide what to ask the user. Finish with
    /// [`Self::end_passkey`], whatever the answer, unless this returns a
    /// refusal. The window is shown without holding the daemon lock.
    pub fn begin_passkey(
        &mut self,
        token: Option<&ClientToken>,
        request: &Request,
    ) -> R<Result<passkeys::Pending, PasskeyRefusal>> {
        let t = token.ok_or("this client is not paired; run `vault pair`")?;
        let (name, _) = self
            .store
            .client(t)
            .ok_or("unknown client token; pair again")?;
        self.last_activity = Instant::now();
        if !self.passkeys_ready() {
            return Err(PASSKEYS_NOT_SET_UP.into());
        }
        self.vault()?;
        let mut saved = Vec::new();
        for (id, _) in self.all_ids()? {
            // Trashed and unreadable items are never offered.
            if let Ok(item) = self.item(&id)
                && let Some(KeyData::Passkey(key)) = &item.key
            {
                saved.push(passkeys::Saved {
                    id,
                    account: item.username.clone(),
                    key: key.clone(),
                });
            }
        }
        let mut pending = match passkeys::prepare(request, saved)? {
            Ok(p) => p,
            Err(refusal) => return Ok(Err(refusal)),
        };
        pending.approver = Some(self.claim_prompt(
            "passkeys need vaultd's confirmation window, which this daemon cannot show",
        )?);
        pending.presence = self.hw.presence.clone();
        pending.client = name;
        pending.token = token.cloned();
        Ok(Ok(pending))
    }

    /// Finish [`Self::begin_passkey`]: make or use the passkey if the user
    /// allowed it. `present` says the operating system checked who they are.
    pub fn end_passkey(
        &mut self,
        pending: passkeys::Pending,
        answer: Result<PasskeyAnswer, String>,
        present: bool,
    ) -> Response {
        // Only a refusal holds off the next window.
        self.finish_prompt(&match &answer {
            Ok(PasskeyAnswer::Deny) => Ok(false),
            Ok(_) => Ok(true),
            Err(m) => Err(m.clone()),
        });
        let client = pending.client.clone();
        let event = if pending.creates() {
            "passkey-create"
        } else {
            "passkey-sign-in"
        };
        let result = self.answer_passkey(pending, answer, present);
        let done = matches!(
            result,
            Ok(Response::PasskeyMade { .. } | Response::PasskeySigned { .. })
        );
        if done || result.is_err() {
            self.store.log_activity(event, &client, done);
        }
        result.unwrap_or_else(Response::Error)
    }

    fn answer_passkey(
        &mut self,
        pending: passkeys::Pending,
        answer: Result<PasskeyAnswer, String>,
        present: bool,
    ) -> R<Response> {
        let refused = |r| Ok(Response::PasskeyRefused(r));
        let answer = answer.map_err(|m| format!("could not show the confirmation window: {m}"))?;
        let (account, typed) = match answer {
            PasskeyAnswer::Allow { account, typed } => (account, typed),
            PasskeyAnswer::Elsewhere => return refused(PasskeyRefusal::Elsewhere),
            PasskeyAnswer::Deny => return refused(PasskeyRefusal::Declined),
        };
        if pending.already_saved() {
            return refused(PasskeyRefusal::AlreadySaved);
        }
        if self.vault.is_none() {
            return Err("the vault was locked while you were asked".into());
        }
        let mut verified = present;
        if let Some(typed) = typed {
            // A wrong one is refused and counts towards the back-off.
            self.prove(&UnlockMethod::Password { password: typed })?;
            verified = true;
        }
        if pending.verification == UserVerification::Required && !verified {
            return Err("this website requires your master password or a presence check".into());
        }
        // Verification the website did not want checked is not claimed.
        let verified = verified && pending.verification != UserVerification::Discouraged;
        let who = GrantWho::from(pending.token.as_ref());
        match pending.finish(account, verified)? {
            passkeys::Outcome::Store { item, response } => {
                let t = now();
                let mut item = *item;
                item.created = t;
                item.modified = t;
                let rng = &mut OsRandom;
                let v = self.vault()?;
                let id = v.new_item_id(rng).map_err(e)?;
                v.put_item(rng, &id, &item.to_bytes()).map_err(e)?;
                // Saved before the website hears of it, so it never
                // registers a key that was lost.
                self.save()?;
                Ok(*response)
            }
            passkeys::Outcome::Sign {
                id,
                client_data_json,
            } => {
                // Read again: it may have been deleted while the window was
                // open.
                let item = self.item(&id)?;
                let Some(KeyData::Passkey(key)) = &item.key else {
                    return Err("that passkey is no longer in the vault".into());
                };
                // "Ask again" items are checked before signing (item-reauth.md
                // 5.4); the window above proved the user, not the item.
                self.ensure_reauth(who, id, &item, "sign in")?;
                passkeys::sign(key, client_data_json, verified)
            }
        }
    }

    /// Handle one request. If it used a key that needs approval, the
    /// response must not be released until [`Self::take_pending_use`] has
    /// been asked and the user allowed it.
    pub fn handle(&mut self, env: Envelope) -> Response {
        self.pending_use = None;
        let event = activity_event(&env.request);
        let who = env
            .token
            .as_ref()
            .and_then(|t| self.store.client(t))
            .map_or_else(|| "unpaired".to_owned(), |(name, _)| name);
        let item = activity_item(&env.request);
        let extra = match &env.request {
            Request::Unlock { method } => vec![activity::factor_of(method)],
            _ => Vec::new(),
        };
        // Pairing with a factor unlocks too: logged under the new
        // program's name.
        let pairing = match &env.request {
            Request::Pair {
                client_name,
                method: Some(m),
                ..
            } => Some((client_name.clone(), activity::factor_of(m))),
            _ => None,
        };
        // A lock is logged first: afterwards there is no log to add to.
        let locking = matches!(env.request, Request::Lock | Request::LockFully);
        if locking {
            self.log_event(
                "lock",
                true,
                None,
                &who,
                &[vault_core::actlog::lock_reason::MANUAL],
            );
        }
        let result = self.dispatch(env);
        if let (Some((name, f)), true) = (&pairing, result.is_ok()) {
            self.log_code(vault_core::actlog::event::UNLOCK, true, None, name, &[*f]);
        }
        if let Some((name, on_failure)) = event {
            let ok = result.is_ok();
            if ok || on_failure {
                self.store.log_activity(name, &who, ok);
                // A failed unlock that was a real guess is logged where it
                // is counted (`prove`), as "unlock failed".
                if !locking && (ok || name != "unlock") {
                    self.log_event(name, ok, item, &who, &extra);
                }
            }
        }
        match result {
            Ok(r) => r,
            Err(m) => Response::Error(m),
        }
    }

    /// Add a line to the activity log (for the SSH agent and Secret Service,
    /// which do not come through [`Self::handle`]).
    pub fn note(&self, event: &str, who: &str, ok: bool) {
        self.store.log_activity(event, who, ok);
    }

    fn dispatch(&mut self, env: Envelope) -> R<Response> {
        let scope = match &env.request {
            Request::Status
            | Request::Init { .. }
            | Request::Pair { .. }
            | Request::PasskeySlots => None,
            Request::SetSync { .. } | Request::CloudAttach { .. } if !self.store.exists() => None,
            _ => {
                let t = env
                    .token
                    .as_ref()
                    .ok_or("this client is not paired; run `vault pair`")?;
                Some(
                    self.store
                        .client_scope(t)
                        .ok_or("unknown client token; pair again")?,
                )
            }
        };
        if scope == Some(ClientScope::Autofill)
            && !matches!(
                env.request,
                Request::Unlock { .. }
                    | Request::PasskeySlots
                    | Request::Lock
                    | Request::LockFully
                    | Request::FindForOrigin { .. }
                    | Request::GetForFill { .. }
                    | Request::TotpForFill { .. }
                    | Request::FormItems { .. }
                    | Request::IdentityForFill { .. }
                    | Request::CardForFill { .. }
                    | Request::SearchForFill { .. }
                    | Request::GetForFillElsewhere { .. }
                    | Request::SaveLogin { .. }
                    | Request::CheckPage { .. }
                    | Request::CheckReuse { .. }
                    | Request::PasskeyCreate { .. }
                    | Request::PasskeyGet { .. }
                    | Request::Generate { .. }
                    | Request::GenerateStyled { .. }
            )
        {
            return Err("not allowed for an autofill client".into());
        }
        if scope.is_some() {
            self.last_activity = Instant::now();
        }

        match env.request {
            Request::Status => {
                // A device that just joined cloud or folder sync has the
                // vault in the synced copy only; adopt it now, so status
                // (and `vault pair`) do not say "no vault" until a restart.
                self.join_from_sync();
                Ok(Response::Status(self.status()))
            }
            Request::Init {
                password,
                client_name,
            } => self.init(&password, &client_name),
            Request::Pair {
                method: Some(UnlockMethod::Hello),
                ..
            } => Err("pair with your password or another full unlock method".into()),
            Request::Pair {
                client_name,
                scope,
                method: Some(method),
            } => {
                let v = self.prove(&method)?;
                self.opened(v, &method);
                let t = token(&mut OsRandom)?;
                self.store
                    .add_client(&client_name, scope, &t)
                    .map_err(|e| e.to_string())?;
                Ok(Response::Paired { token: t })
            }
            Request::Pair { method: None, .. } => {
                Err("pairing without a factor goes through the server's approval prompt".into())
            }
            Request::Unlock {
                method: UnlockMethod::Hello,
            } => {
                // The socket server asks without the daemon lock (see
                // `begin_quick_unlock`); this path is for direct callers.
                if self.vault.is_some() {
                    return Ok(Response::Ok);
                }
                if self.parked.is_none() || !self.quick_open() {
                    self.parked = None;
                    return Err(QUICK_NOT_NOW.into());
                }
                let hello = self.hw.presence.clone().ok_or(QUICK_NOT_NOW)?;
                let verdict = hello.verify("Unlock Secret Vault");
                self.finish_quick_unlock(verdict)
            }
            Request::Unlock { method } => {
                let v = self.prove(&method)?;
                self.opened(v, &method);
                Ok(Response::Ok)
            }
            Request::SetSync { path } => self.set_sync(path),
            Request::CloudGet => self.cloud_get(),
            Request::CloudSet { settings } => self.cloud_set(settings),
            Request::CloudAttach { device, file } => self.cloud_attach(device, file),
            Request::Lock => {
                self.lock();
                Ok(Response::Ok)
            }
            Request::LockFully => {
                self.lock_fully();
                Ok(Response::Ok)
            }
            Request::Panic { all } => self.panic(all),
            Request::Generate { options } => {
                let style = PasswordStyle::Random(options).to_core();
                Ok(Response::Generated(
                    generator::generate(&mut OsRandom, &style).map_err(e)?,
                ))
            }
            Request::GenerateStyled { style: s } => Ok(Response::Generated(
                generator::generate(&mut OsRandom, &s.to_core())
                    .map_err(|_| "choose 3 to 10 words and a separator of up to 3 characters")?,
            )),
            Request::PasskeySlots => self.passkey_slots(),
            Request::AppApprovals => Ok(Response::AppApprovals(
                self.app_allowed
                    .iter()
                    .map(|(program, since)| AppApproval {
                        program: program.clone(),
                        since: *since,
                    })
                    .collect(),
            )),
            Request::RevokeAppApproval { program: None } => {
                self.app_allowed.clear();
                Ok(Response::Ok)
            }
            Request::RevokeAppApproval {
                program: Some(program),
            } => match self.app_allowed.remove(&program) {
                Some(_) => Ok(Response::Ok),
                None => Err(format!("{program} was not allowed")),
            },
            Request::ImportAppPasswords => {
                Err("importing app passwords goes through the server".into())
            }
            other => {
                let who = GrantWho::from(env.token.as_ref());
                self.unlocked(other, who)
            }
        }
    }

    /// Slots a phone passkey can open: FIDO2 slots that check the PIN.
    fn passkey_slots(&mut self) -> R<Response> {
        let parsed;
        let metas: Vec<&KeyslotMeta> = match &self.vault {
            Some(v) => v.slots().collect(),
            None => {
                self.join_from_sync();
                let bytes = self
                    .store
                    .read()
                    .map_err(|_| "no vault; run `vault init`")?;
                parsed = ParsedVault::parse(&bytes).map_err(e)?;
                parsed.slots().collect()
            }
        };
        Ok(Response::PasskeySlots(
            metas
                .into_iter()
                .filter_map(|m| match &m.factor {
                    Factor::PasswordFido2 {
                        credential_id,
                        rp_id,
                        prf_input,
                        require_uv: true,
                    } => Some(PasskeySlot {
                        credential_id: credential_id.clone(),
                        rp_id: rp_id.clone(),
                        prf_input: *prf_input,
                    }),
                    _ => None,
                })
                .collect(),
        ))
    }

    /// Hold a vault just unlocked with `method`, and catch up with the
    /// synced copy. A full unlock starts a new quick unlock window.
    fn opened(&mut self, mut v: Vault, method: &UnlockMethod) {
        v.set_device(self.device);
        self.vault = Some(v);
        // Pairing opens the vault without a token, so without counting as use.
        self.last_activity = Instant::now();
        self.parked = None;
        self.quick_until = (self.quick_hours > 0)
            .then(|| SystemTime::now() + Duration::from_secs(u64::from(self.quick_hours) * 3600));
        // The device key opens under the vault key it was sealed with, so it
        // is opened before a merge can take a newer key; the save after
        // such a merge seals it again.
        self.enrol_device();
        let pre = self.pre_merge_mirror_key();
        self.sync_now(Some(method), true);
        self.sync_shared(true);
        self.reseal_device_key();
        if let Err(err) = self.publish_device_record(None) {
            eprintln!("vaultd: could not update this device's registry entry: {err}");
        }
        self.file_digest = self.store.file_digest();
        self.init_log(pre);
        self.refresh_standby_keys();
    }

    /// The record filed under this device's id, if it verifies. It may have
    /// been signed by another key (someone with the vault key, or an old
    /// key of this device): callers compare `device_pub`.
    fn record_under_my_id(&self) -> Option<DeviceRecord> {
        let v = self.vault.as_ref()?;
        let name = registry::setting_name(self.device);
        DeviceRecord::open(&name, v.setting(&name)?).ok()
    }

    /// Write this device's registry record (device-management.md 3.3, 4.3)
    /// when it is missing, names other keys, or was last seen before today;
    /// `rename` changes its name. Written at most once a day otherwise, so
    /// syncing does not churn. `key_epoch` only ever goes up: it is one more
    /// than any record ever filed under this id whenever the keys differ, so
    /// an older record put back by someone with the vault key is visible as
    /// an older epoch.
    fn publish_device_record(&mut self, rename: Option<&str>) -> R<()> {
        let Some(d) = self.device_key.as_ref() else {
            return Ok(());
        };
        let today = registry::day(now());
        let public = d.key.public();
        let standby = self
            .open_standby()
            .ok_or("this device's standby key does not open")?
            .public();
        let filed = self.record_under_my_id();
        // Name, creation time and cloud details are only taken over from a
        // record this device signed itself.
        let mine = filed.as_ref().filter(|o| o.device_pub == public);
        let keys_same = mine.is_some_and(|o| o.standby_pub == standby);
        let name = rename
            .map(str::to_owned)
            .or_else(|| mine.map(|o| o.name.clone()));
        if keys_same
            && mine
                .is_some_and(|o| o.last_seen >= today && name.as_deref() == Some(o.name.as_str()))
        {
            return Ok(());
        }
        let platform = Platform::current();
        let seen_epoch = self
            .highest_epoch()
            .max(filed.as_ref().map_or(0, |o| o.key_epoch));
        let key_epoch =
            registry::next_epoch(filed.as_ref().map(|o| (o.key_epoch, keys_same)), seen_epoch)
                .ok_or(
                    "this device's key epoch is at its limit; its registry entry is not changed",
                )?;
        let rec = DeviceRecord {
            device_id: self.device,
            name: name.unwrap_or_else(|| {
                format!("{} device {:04x}", platform.name(), self.device & 0xffff)
            }),
            platform,
            created: mine.map_or(now(), |o| o.created),
            device_pub: public,
            standby_pub: standby,
            key_epoch,
            cloud_device: mine.and_then(|o| o.cloud_device.clone()),
            local_slots: mine.map_or_else(Vec::new, |o| o.local_slots.clone()),
            last_seen: today,
        };
        let value = rec.sign(&d.key).map_err(e)?;
        let _ = self
            .store
            .write_state("registry-epoch", &key_epoch.to_le_bytes());
        let setting = registry::setting_name(self.device);
        self.vault()?
            .set_setting(&setting, Some(&value))
            .map_err(e)?;
        self.save()
    }

    /// The highest key epoch this device has published (state file).
    fn highest_epoch(&self) -> u64 {
        self.store
            .read_state("registry-epoch")
            .and_then(|b| <[u8; 8]>::try_from(b.as_slice()).ok())
            .map_or(0, u64::from_le_bytes)
    }

    /// Keep the standby keys of this vault's devices for checking panic
    /// signals while locked (panic-lock.md 3.4). Read from the registry,
    /// only while unlocked.
    fn refresh_standby_keys(&mut self) {
        use crate::panic::{STANDBY_KEYS, StandbyKeys};
        let Some(v) = self.vault.as_ref() else { return };
        let now: Vec<(u64, u32, Vec<u8>)> = v
            .settings_with_prefix(registry::SETTING_PREFIX)
            .take(256)
            .filter_map(|(n, b)| DeviceRecord::open(n, b).ok())
            .filter_map(|r| {
                Some((
                    r.device_id,
                    u32::try_from(r.key_epoch).ok()?,
                    r.standby_pub.to_bytes(),
                ))
            })
            .collect();
        let old = self
            .store
            .read_state(STANDBY_KEYS)
            .and_then(|b| StandbyKeys::decode(&b))
            .unwrap_or_default();
        let new = old.refresh(v.vault_id(), now);
        if new != old
            && let Err(err) = self.store.write_state(STANDBY_KEYS, &new.encode())
        {
            eprintln!("vaultd: could not keep the devices' standby keys: {err}");
        }
    }

    /// Lock for a panic: everything [`Daemon::lock`] does, and the quick
    /// unlock key is forgotten so the next unlock needs the full factors.
    fn panic_lock_here(&mut self) {
        self.lock();
        self.parked = None;
        self.quick_until = None;
    }

    /// `Request::Panic` (panic-lock.md 5.1): lock first, then sign and
    /// write the signal for the other devices.
    fn panic(&mut self, all: bool) -> R<Response> {
        use crate::panic::{SIGNAL_SEEN, STANDBY_KEYS, Seen, StandbyKeys};
        use vault_core::signal::{Kind, Panic, Scope, Signal};
        self.panic_lock_here();
        if !all {
            return Ok(Response::Panicked { sent_to: None });
        }
        let locked = "This device is locked, but the other devices could not be told";
        let Some(synced) = self.store.sync_path() else {
            return Err(format!(
                "{locked}: this vault is not synced through a folder (cloud sync carries panic signals in a later version)"
            ));
        };
        let vault_id = self
            .store
            .read_state(STANDBY_KEYS)
            .and_then(|b| StandbyKeys::decode(&b))
            .map(|k| k.vault_id)
            .ok_or(format!("{locked}: unlock once with this version first"))?;
        let standby = self
            .open_standby()
            .ok_or(format!("{locked}: this device's standby key does not open"))?;
        let key_epoch = u32::try_from(self.highest_epoch()).map_err(|_| locked.to_string())?;
        let mut seen = Seen::decode(&self.store.read_state(SIGNAL_SEEN).unwrap_or_default());
        let mut sig = Signal {
            vault_id,
            issuer: self.device,
            counter: 0,
            issued_at: now(),
            kind: Kind::Panic,
            key_epoch,
            body: Panic {
                scope: Scope::AllButIssuer,
                full_unlock_next: true,
                clear_clipboard: true,
                stop_client_caches: true,
            }
            .encode()
            .map_err(e)?,
        };
        sig.counter = seen.last(sig.series()).unwrap_or(0) + 1;
        // The counter is stored before signing, so a crash never reuses it.
        seen.set(sig.series(), sig.counter);
        self.store
            .write_state(SIGNAL_SEEN, &seen.encode())
            .map_err(|err| format!("{locked}: {err}"))?;
        let bytes = sig.sign_standby(&standby).map_err(e)?;
        let dir = crate::panic::folder(&synced);
        let path = dir.join(crate::panic::file_name(&sig));
        std::fs::create_dir_all(&dir)
            .and_then(|()| crate::store::write_atomic(&path, &bytes))
            .map_err(|err| format!("{locked}: {}: {err}", dir.display()))?;
        Ok(Response::Panicked {
            sent_to: Some(dir.display().to_string()),
        })
    }

    /// Look for new panic signals in the sync folder (panic-lock.md 5.2),
    /// locked or not, and lock when one is for this device.
    fn scan_signals(&mut self) {
        use crate::panic::{
            MAX_FILE, MAX_FILES_PER_SCAN, Outcome, SIGNAL_SEEN, STANDBY_KEYS, Seen, StandbyKeys,
        };
        let Some(synced) = self.store.sync_path() else {
            return;
        };
        let Ok(entries) = std::fs::read_dir(crate::panic::folder(&synced)) else {
            return;
        };
        let Some(keys) = self
            .store
            .read_state(STANDBY_KEYS)
            .and_then(|b| StandbyKeys::decode(&b))
        else {
            return;
        };
        let mut names: Vec<_> = entries
            .filter_map(Result::ok)
            .map(|e| e.file_name())
            .filter(|n| !self.panic_rx.handled.contains(n))
            .filter(|n| n.to_str().is_some_and(|s| s.ends_with(".sig")))
            .collect();
        if names.is_empty() {
            return;
        }
        names.sort();
        names.truncate(MAX_FILES_PER_SCAN);
        let mut seen = Seen::decode(&self.store.read_state(SIGNAL_SEEN).unwrap_or_default());
        let dir = crate::panic::folder(&synced);
        for name in names {
            let path = dir.join(&name);
            let ok_size =
                std::fs::metadata(&path).is_ok_and(|m| m.is_file() && m.len() <= MAX_FILE);
            let outcome = if ok_size {
                match std::fs::read(&path) {
                    Ok(bytes) => crate::panic::judge(
                        &bytes,
                        self.device,
                        &keys,
                        &mut seen,
                        &mut self.panic_rx.last_acted,
                    ),
                    Err(_) => Outcome::Later,
                }
            } else {
                Outcome::Refused("not a signal file")
            };
            if outcome != Outcome::Later {
                self.panic_rx.handled.insert(name.clone());
            }
            match outcome {
                Outcome::Lock { issuer, .. } => {
                    // Stored before acting (5.2 step 5).
                    let _ = self.store.write_state(SIGNAL_SEEN, &seen.encode());
                    self.panic_lock_here();
                    self.store.log_activity(
                        "panic-lock-received",
                        &format!("device {issuer:016x}"),
                        true,
                    );
                }
                Outcome::Refused(why) => {
                    self.store.log_activity(
                        "panic-signal-refused",
                        &format!("{why}: {}", name.to_string_lossy()),
                        false,
                    );
                }
                Outcome::Ignored | Outcome::Later => {}
            }
        }
        let _ = self.store.write_state(SIGNAL_SEEN, &seen.encode());
    }

    /// Every valid registry record, this device's first. Records are
    /// checked (cheap shape test, then the signature) before anything is
    /// capped, so junk settings cannot hide real devices; the work itself is
    /// bounded by [`MAX_CHECKED`] checks, and [`MAX_LISTED`] valid records
    /// are listed. A record older than one seen before, or with another key
    /// at the same epoch, is listed with a warning (the registry is trust on
    /// first use, docs/threat-model.md).
    fn devices(&mut self) -> R<Vec<DeviceInfo>> {
        const MAX_CHECKED: usize = 1024;
        const MAX_LISTED: usize = 256;
        let me = self.device;
        let my_pub = self.device_key.as_ref().map(|d| d.key.public());
        let mut seen =
            registry::Seen::from_bytes(&self.store.read_state("registry-seen").unwrap_or_default());
        let before = seen.clone();
        let v = self.vault()?;
        let mut out: Vec<DeviceInfo> = v
            .settings_with_prefix(registry::SETTING_PREFIX)
            .filter(|(n, _)| registry::name_shape_ok(n))
            .take(MAX_CHECKED)
            .filter_map(|(n, b)| DeviceRecord::open(n, b).ok())
            .take(MAX_LISTED)
            .map(|r| {
                let warning = match seen.observe(&r) {
                    registry::Standing::Fine => None,
                    registry::Standing::RolledBack => Some(
                        "an older record than one seen before: it may have been put back by someone with the vault key"
                            .to_owned(),
                    ),
                    registry::Standing::KeyChanged => Some(
                        "the device key changed without a new key epoch".to_owned(),
                    ),
                };
                DeviceInfo {
                    id: r.device_id,
                    // Filed under this id but signed by another key: not ours.
                    this_device: r.device_id == me && my_pub.as_ref() == Some(&r.device_pub),
                    safety_code: vault_core::identity::safety_code(&r.device_pub.fingerprint()),
                    name: r.name,
                    platform: r.platform.name().into(),
                    created: r.created,
                    last_seen: r.last_seen,
                    key_epoch: r.key_epoch,
                    warning,
                }
            })
            .collect();
        if seen != before {
            let _ = self.store.write_state("registry-seen", &seen.to_bytes());
        }
        out.sort_by_key(|d| (!d.this_device, d.name.to_lowercase()));
        Ok(out)
    }

    /// The hardware that protects this device's key files: the TPM on Linux
    /// and Windows when there is one, else nothing. The Mac's Secure Enclave
    /// is not used for these files yet: its helper may ask for Touch ID,
    /// which must not happen at every unlock.
    fn device_hw_kind(&self) -> HwKind {
        match &self.hw.tpm {
            Some(_) if !cfg!(target_os = "macos") => HwKind::Tpm,
            _ => HwKind::None,
        }
    }

    /// A fresh 32-byte hardware secret sealed by this device's TPM or
    /// enclave: (kind, blob, secret). Falls back to no hardware if sealing
    /// fails, so a broken TPM never stops the vault from opening.
    fn new_hw_secret(&self) -> (HwKind, Vec<u8>, Option<ProtectedKey>) {
        let kind = self.device_hw_kind();
        if let (Some(tpm), true) = (&self.hw.tpm, kind != HwKind::None) {
            let mut s = Zeroizing::new([0u8; 32]);
            if OsRandom.fill(&mut s[..]).is_ok()
                && let Ok(blob) = tpm.seal(&s, None, false)
                && !blob.is_empty()
                && blob.len() <= vault_core::device::MAX_HW_BLOB
            {
                return (kind, blob, Some(ProtectedKey::from_ref(&s)));
            }
            eprintln!(
                "vaultd: the TPM could not seal this device's key; it is kept with file permissions only, and the TPM is tried again at the next unlock"
            );
            if !self.no_tpm_logged.replace(true) {
                self.store
                    .log_activity("device-key-no-tpm", "vaultd", false);
            }
        }
        (HwKind::None, Vec::new(), None)
    }

    /// Unseal a key file's hardware secret with this device's TPM or enclave.
    fn unseal_hw(&self, kind: HwKind, blob: &[u8]) -> Option<ProtectedKey> {
        if kind == HwKind::None {
            return None;
        }
        let k = self.hw.tpm.as_ref()?.unseal(blob, None, false).ok()?;
        Some(ProtectedKey::from_ref(k.expose()))
    }

    fn expected_kind(&self, name: &str) -> HwKind {
        HwKind::from_u8(
            self.store
                .read_state(name)
                .and_then(|b| b.first().copied())
                .unwrap_or(0),
        )
        .unwrap_or(HwKind::None)
    }

    /// Open the device key from `file` as protected by `kind`. `Err(None)`:
    /// the TPM did not answer (nothing is decided); `Err(Some(_))`: the file
    /// did not open, and why.
    fn open_device_file(
        &self,
        file: &[u8],
        kind: HwKind,
    ) -> Result<DeviceKeyState, Option<vault_core::Error>> {
        let blob = vault_core::device::device_seed_info(file)
            .map(|i| i.hw_blob)
            .unwrap_or_default();
        let mut hw = self.unseal_hw(kind, &blob);
        if kind != HwKind::None && hw.is_none() && !blob.is_empty() {
            return Err(None);
        }
        let v = self
            .vault
            .as_ref()
            .ok_or(Some(vault_core::Error::NotFound))?;
        let opened = match &mut hw {
            Some(p) => p.with(|k| v.open_device_key(file, self.device, kind, Some(k))),
            None => v.open_device_key(file, self.device, kind, None),
        };
        match opened {
            Ok(key) => Ok(DeviceKeyState {
                key,
                epoch: v.key_epoch(),
                kind,
                blob,
                hw_secret: hw,
            }),
            Err(err) => Err(Some(err)),
        }
    }

    /// Write the device key file and the protection this device expects for
    /// it, in an order a crash cannot turn into a replaced key. Moving to
    /// no hardware writes the kind first, any other move writes the file
    /// first: the file then claims at least what the kind says, and
    /// [`Daemon::enrol_device`] accepts a file that claims a TPM seal this
    /// device's TPM opens (the claim can only be honoured by the TPM, so it
    /// cannot be used to downgrade).
    fn write_device_files(store: &Store, kind: HwKind, file: &[u8]) -> Result<(), String> {
        let w = |r: std::io::Result<()>| r.map_err(|err| err.to_string());
        if kind == HwKind::None {
            w(store.write_state("device-hw", &[kind as u8]))?;
            w(store.write_state("device-key", file))
        } else {
            w(store.write_state("device-key", file))?;
            w(store.write_state("device-hw", &[kind as u8]))
        }
    }

    /// Open this device's key, or make the device and standby keys on the
    /// first unlock after upgrade (device-management.md 4.1). The key file
    /// is tried with the protection recorded for it, then with a TPM seal it
    /// claims (a crash between the two writes), then the `.prev` copy kept
    /// while the vault key changes (a crash between sealing it again and
    /// saving the vault), then a copy kept for this vault when another
    /// vault used the files. Keys are replaced only when no copy opens, and
    /// the old file is kept (`device-key-old`, or per vault) rather than
    /// overwritten; when the TPM merely fails to answer nothing is replaced
    /// and the next unlock tries again. Never fails the unlock.
    fn enrol_device(&mut self) {
        let Some(vid) = self.vault.as_ref().map(|v| hex_id(&v.vault_id())) else {
            return;
        };
        if self.device_key.is_some() {
            return;
        }
        let mut expected = self.expected_kind("device-hw");
        let stash = format!("device-key-v{vid}");
        let stash_hw = format!("device-hw-v{vid}");
        let mut last: Option<(Vec<u8>, vault_core::Error)> = None;
        let mut opened = None;
        for (name, hw_name) in [
            ("device-key", "device-hw"),
            ("device-key-prev", "device-hw"),
            (stash.as_str(), stash_hw.as_str()),
        ] {
            let Some(file) = self.store.read_state(name) else {
                continue;
            };
            let kind = self.expected_kind(hw_name);
            let claim = vault_core::device::device_seed_info(&file).map(|i| i.hw_kind);
            let mut kinds = vec![kind];
            if let Ok(c) = claim
                && c != kind
                && c != HwKind::None
            {
                kinds.push(c);
            }
            for k in kinds {
                match self.open_device_file(&file, k) {
                    Ok(st) => {
                        opened = Some((st, name, file));
                        break;
                    }
                    Err(None) => {
                        // The TPM did not answer: leave the files for next time.
                        eprintln!(
                            "vaultd: the TPM did not unseal this device's key; trying again at the next unlock"
                        );
                        return;
                    }
                    Err(Some(err)) => {
                        if name == "device-key" {
                            last = Some((file.clone(), err));
                        }
                    }
                }
            }
            if opened.is_some() {
                break;
            }
        }
        let renew = opened.is_none();
        if let Some((st, name, file)) = opened {
            // Put the opened copy back as the device key.
            if (name != "device-key" || st.kind != expected)
                && Self::write_device_files(&self.store, st.kind, &file).is_err()
            {
                eprintln!("vaultd: could not restore this device's key file");
            }
            expected = st.kind;
            self.device_key = Some(st);
        } else if let Some((file, err)) = &last {
            // Nothing opens it. Keep the old file: a different vault's key
            // file under that vault's name, anything else as `-old`.
            let other = (*err == vault_core::Error::DifferentVault)
                .then(|| vault_core::device::device_seed_info(file).ok())
                .flatten()
                .and_then(|i| i.vault_id);
            let (keep, keep_hw) = match other {
                Some(id) => (
                    format!("device-key-v{}", hex_id(&id)),
                    Some(format!("device-hw-v{}", hex_id(&id))),
                ),
                None => ("device-key-old".to_owned(), None),
            };
            let _ = self.store.write_state(&keep, file);
            if let Some(h) = keep_hw {
                let _ = self.store.write_state(&h, &[expected as u8]);
            }
            self.store
                .log_activity("device-key-renewed", "vaultd", false);
        }
        if renew {
            if let Err(err) = self.make_device_keys() {
                eprintln!("vaultd: could not make this device's keys: {err}");
            }
            return;
        }
        // The standby key is checked on its own: a crash while writing, or a
        // broken file, gets a new standby key without touching the device key.
        if self.open_standby().is_none() {
            let s_kind = self.expected_kind("standby-hw");
            let s_blob = self
                .store
                .read_state("standby-key")
                .and_then(|f| vault_core::device::standby_seed_info(&f).ok())
                .map(|i| i.hw_blob)
                .unwrap_or_default();
            if s_kind != HwKind::None
                && !s_blob.is_empty()
                && self.unseal_hw(s_kind, &s_blob).is_none()
            {
                return;
            }
            self.store
                .log_activity("standby-key-renewed", "vaultd", false);
            if let Err(err) = self.make_standby_key() {
                eprintln!("vaultd: could not make this device's standby key: {err}");
            }
        }
        // A device that fell back to no TPM once tries to use it again.
        if expected == HwKind::None && self.device_hw_kind() != HwKind::None {
            self.upgrade_device_key_hw();
        }
    }

    /// The standby key, if its file opens with the protection recorded for it.
    fn open_standby(&self) -> Option<StandbyKey> {
        let f = self.store.read_state("standby-key")?;
        let kind = self.expected_kind("standby-hw");
        let blob = vault_core::device::standby_seed_info(&f).ok()?.hw_blob;
        let mut hw = self.unseal_hw(kind, &blob);
        match &mut hw {
            Some(p) => {
                p.with(|k| vault_core::device::open_standby_key(&f, self.device, kind, Some(k)))
            }
            None => vault_core::device::open_standby_key(&f, self.device, kind, None),
        }
        .ok()
    }

    /// Seal the device key under the TPM after an earlier fallback.
    fn upgrade_device_key_hw(&mut self) {
        let (kind, blob, mut hw) = self.new_hw_secret();
        if kind == HwKind::None {
            return;
        }
        let (Some(v), Some(d)) = (self.vault.as_ref(), self.device_key.as_mut()) else {
            return;
        };
        let Some(p) = hw.as_mut() else { return };
        let Ok(file) =
            p.with(|k| v.seal_device_key(&mut OsRandom, &d.key, self.device, kind, &blob, Some(k)))
        else {
            return;
        };
        if Self::write_device_files(&self.store, kind, &file).is_ok() {
            d.kind = kind;
            d.blob = blob;
            d.hw_secret = hw;
            d.epoch = v.key_epoch();
        }
    }

    fn make_standby_key(&mut self) -> R<()> {
        let standby = StandbyKey::generate(&mut OsRandom).map_err(e)?;
        let (s_kind, s_blob, mut s_hw) = self.new_hw_secret();
        let s_file = match &mut s_hw {
            Some(p) => p.with(|k| {
                vault_core::device::seal_standby_key(
                    &mut OsRandom,
                    &standby,
                    self.device,
                    s_kind,
                    &s_blob,
                    Some(k),
                )
            }),
            None => vault_core::device::seal_standby_key(
                &mut OsRandom,
                &standby,
                self.device,
                s_kind,
                &s_blob,
                None,
            ),
        }
        .map_err(e)?;
        let w = |r: std::io::Result<()>| r.map_err(|err| err.to_string());
        w(self.store.write_state("standby-hw", &[s_kind as u8]))?;
        w(self.store.write_state("standby-key", &s_file))
    }

    fn make_device_keys(&mut self) -> R<()> {
        let v = self.vault.as_ref().ok_or("vault is locked")?;
        let key = DeviceKey::generate(&mut OsRandom).map_err(e)?;
        let (kind, blob, mut hw) = self.new_hw_secret();
        let file = match &mut hw {
            Some(p) => p.with(|k| {
                v.seal_device_key(&mut OsRandom, &key, self.device, kind, &blob, Some(k))
            }),
            None => v.seal_device_key(&mut OsRandom, &key, self.device, kind, &blob, None),
        }
        .map_err(e)?;
        Self::write_device_files(&self.store, kind, &file)?;
        let epoch = v.key_epoch();
        self.make_standby_key()?;
        self.device_key = Some(DeviceKeyState {
            key,
            epoch,
            kind,
            blob,
            hw_secret: hw,
        });
        self.store.log_activity("device-keys-made", "vaultd", true);
        Ok(())
    }

    /// Seal the device key again if the vault key changed since it was
    /// sealed (device-management.md 3.2), so it still opens at the next
    /// unlock. The file it replaces is kept as `device-key-prev` until the
    /// vault file with the new key is saved ([`Daemon::reseal_done`]): this
    /// runs before that save, so a crash on either side of it leaves a
    /// file that opens under the vault file on disk.
    fn reseal_device_key(&mut self) {
        let (Some(v), Some(d)) = (self.vault.as_ref(), self.device_key.as_mut()) else {
            return;
        };
        if d.epoch == v.key_epoch() {
            return;
        }
        let sealed = match &mut d.hw_secret {
            Some(p) => p.with(|k| {
                v.seal_device_key(&mut OsRandom, &d.key, self.device, d.kind, &d.blob, Some(k))
            }),
            None => v.seal_device_key(&mut OsRandom, &d.key, self.device, d.kind, &d.blob, None),
        };
        let Ok(new) = sealed else {
            eprintln!("vaultd: could not seal this device's key under the new vault key");
            return;
        };
        if let Some(old) = self.store.read_state("device-key")
            && self.store.write_state("device-key-prev", &old).is_err()
        {
            eprintln!("vaultd: could not keep the old device key file; it is not sealed again");
            return;
        }
        match self.store.write_state("device-key", &new) {
            Ok(()) => d.epoch = v.key_epoch(),
            Err(_) => {
                eprintln!("vaultd: could not seal this device's key under the new vault key")
            }
        }
    }

    /// The vault file with the current vault key is saved: the kept copy of
    /// the device key file is no longer needed.
    fn reseal_done(&self) {
        if let (Some(v), Some(d)) = (self.vault.as_ref(), self.device_key.as_ref())
            && d.epoch == v.key_epoch()
        {
            self.store.remove_state("device-key-prev");
        }
    }

    fn set_sync(&mut self, path: Option<String>) -> R<Response> {
        let path = path.map(PathBuf::from);
        if let Some(p) = &path {
            if p.file_name().is_none() {
                return Err("give the path of a file, such as ~/OneDrive/vault.svault".into());
            }
            let dir = p.parent().filter(|d| !d.as_os_str().is_empty());
            if dir.is_some_and(|d| !d.is_dir()) {
                return Err(format!("{} is not a folder", dir.unwrap_or(p).display()));
            }
            if p == self.store.vault_path() {
                return Err(
                    "that is the vault file itself; choose a file in a synced folder".into(),
                );
            }
        }
        self.store
            .set_sync_path(path.as_deref())
            .map_err(|e| e.to_string())?;
        self.sync = path.map(SyncState::new);
        self.join_from_sync();
        if self.vault.is_some() {
            self.sync_now(None, true);
        }
        Ok(Response::Status(self.status()))
    }

    /// The folder `vault-sync` mirrors to the cloud mailbox: `cloud` next to
    /// the vault file (docs/cloud-sync.md).
    fn cloud_dir(&self) -> PathBuf {
        self.store
            .vault_path()
            .parent()
            .unwrap_or(std::path::Path::new("."))
            .join("cloud")
    }

    /// The secure sends the vault remembers (format.md 5.2, `sends`).
    fn sends(&mut self) -> R<Vec<SentSend>> {
        match self.vault()?.setting(SENDS_SETTING) {
            Some(b) => postcard::from_bytes(b)
                .map_err(|_| "the vault's list of sends is unreadable".into()),
            None => Ok(Vec::new()),
        }
    }

    fn sends_update(&mut self, add: Vec<SentSend>, remove: &[String]) -> R<Response> {
        let before = self.sends()?;
        let t = now();
        let mut list = before.clone();
        list.retain(|s| {
            s.expires > t
                && !remove.contains(&s.send_id)
                && !add.iter().any(|a| a.send_id == s.send_id)
        });
        for mut s in add {
            if s.send_id.len() != 22 {
                return Err("a send id is 22 characters".into());
            }
            truncate(&mut s.note, MAX_SEND_NOTE);
            if let Some(w) = &mut s.what {
                truncate(&mut w.field, MAX_SEND_FIELD);
            }
            list.push(s);
        }
        // The server keeps at most 50 live sends; the oldest go first.
        let extra = list.len().saturating_sub(MAX_SEND_RECORDS);
        list.drain(..extra);
        if list != before {
            let bytes = if list.is_empty() {
                None
            } else {
                Some(vault_ipc::to_secret_vec(&list).map_err(|e| e.to_string())?)
            };
            self.vault()?
                .set_setting(SENDS_SETTING, bytes.as_ref().map(|b| b.as_slice()))
                .map_err(e)?;
            self.save()?;
        }
        Ok(Response::Ok)
    }

    fn cloud_get(&mut self) -> R<Response> {
        let settings = match self.vault.as_ref().and_then(|v| v.setting(CLOUD_SETTING)) {
            Some(b) => Some(
                postcard::from_bytes::<CloudSettings>(b)
                    .map_err(|_| "the vault's cloud sync settings are unreadable")?,
            ),
            None => None,
        };
        let device = std::fs::read_to_string(self.cloud_dir().join(CLOUD_DEVICE_FILE))
            .ok()
            .map(Zeroizing::new)
            .and_then(|t| CloudDevice::from_text(&t));
        let helper = std::fs::read_to_string(self.cloud_dir().join(CLOUD_HELPER_FILE))
            .ok()
            .and_then(|t| HelperStatus::from_text(&t));
        Ok(Response::Cloud(CloudInfo {
            settings,
            device,
            helper,
        }))
    }

    fn cloud_set(&mut self, settings: Option<CloudSettings>) -> R<Response> {
        let bytes = settings
            .map(|s| vault_ipc::to_secret_vec(&s))
            .transpose()
            .map_err(|e| e.to_string())?;
        self.vault()?
            .set_setting(CLOUD_SETTING, bytes.as_ref().map(|b| b.as_slice()))
            .map_err(e)?;
        self.save()?;
        Ok(Response::Ok)
    }

    fn cloud_attach(&mut self, device: Option<CloudDevice>, file: Option<Vec<u8>>) -> R<Response> {
        let dir = self.cloud_dir();
        let copy = dir.join(CLOUD_COPY_FILE);
        let Some(d) = device else {
            match std::fs::remove_file(dir.join(CLOUD_DEVICE_FILE)) {
                Err(err) if err.kind() != std::io::ErrorKind::NotFound => {
                    return Err(err.to_string());
                }
                _ => {}
            }
            let _ = std::fs::remove_file(dir.join(CLOUD_HELPER_FILE));
            if self.store.sync_path().as_deref() == Some(copy.as_path()) {
                return self.set_sync(None);
            }
            return Ok(Response::Status(self.status()));
        };
        check_device(&d)?;
        let mut b = std::fs::DirBuilder::new();
        b.recursive(true);
        #[cfg(unix)]
        std::os::unix::fs::DirBuilderExt::mode(&mut b, 0o700);
        b.create(&dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?;
        crate::store::write_atomic(&dir.join(CLOUD_DEVICE_FILE), d.to_text().as_bytes())
            .map_err(|e| e.to_string())?;
        if let Some(f) = file {
            crate::store::write_atomic(&copy, &f).map_err(|e| e.to_string())?;
        }
        self.set_sync(Some(copy.display().to_string()))
    }

    fn me(&self) -> R<(Identity, String)> {
        self.identity().ok_or_else(|| {
            "make your sharing card first (Sharing page, or `vault share card`)".into()
        })
    }

    fn collections(&self) -> Response {
        let me = self
            .identity()
            .map(|(i, _)| i.public().fingerprint())
            .unwrap_or_default();
        Response::Collections(self.shared.info(&me))
    }

    fn sharing(&mut self, req: Request) -> R<Response> {
        use crate::shared::{Joined, card, read_card};
        let rng = &mut OsRandom;
        match req {
            Request::SharingIdentity { name } => {
                if self.identity().is_none() {
                    let name = name
                        .map(|n| n.trim().to_owned())
                        .filter(|n| !n.is_empty() && n.len() <= 64)
                        .ok_or("give the name others will see you as (up to 64 characters)")?;
                    let id = Identity::generate(rng).map_err(e)?;
                    let raw = vault_ipc::to_secret_vec(&crate::shared::IdentitySetting {
                        seed: *id.seed(),
                        name,
                    })
                    .map_err(|e| e.to_string())?;
                    self.vault()?
                        .set_setting(crate::shared::IDENTITY_SETTING, Some(&raw))
                        .map_err(e)?;
                    self.save()?;
                }
                let (me, name) = self.me()?;
                let pk = me.public();
                Ok(Response::SharingCard {
                    card: card(&name, &pk),
                    safety: pk.safety_code(),
                    fingerprint: pk.fingerprint(),
                    name,
                })
            }
            Request::Collections => Ok(self.collections()),
            Request::CollectionCreate { name, device } => {
                check_device(&device)?;
                let (me, my_name) = self.me()?;
                let mut v = Vault::new_collection(rng, &me, &my_name, name.trim()).map_err(e)?;
                v.set_device(self.device);
                let bytes = v.to_bytes(rng).map_err(e)?;
                let j = Joined {
                    id: v.vault_id(),
                    owner: me.public().fingerprint(),
                    name: name.trim().to_owned(),
                    device,
                };
                let mut list = self.joined();
                list.push(j.clone());
                self.shared.create(j, v, &bytes)?;
                self.set_joined(&list)?;
                Ok(self.collections())
            }
            Request::CollectionAddMember { id, name, card } => {
                let (me, _) = self.me()?;
                let (suggested, pk) = read_card(&card)?;
                let name = Some(name.trim().to_owned())
                    .filter(|n| !n.is_empty())
                    .unwrap_or(suggested);
                self.shared
                    .vault_mut(&id)?
                    .add_member(rng, &me, &name, &pk)
                    .map_err(e)?;
                self.save_at(Some(id))?;
                Ok(self.collections())
            }
            Request::CollectionRemoveMember { id, member } => {
                let (me, _) = self.me()?;
                self.shared
                    .vault_mut(&id)?
                    .remove_member(rng, &me, &member)
                    .map_err(e)?;
                self.save_at(Some(id))?;
                Ok(self.collections())
            }
            Request::CollectionJoin { device, file } => {
                check_device(&device)?;
                let (me, _) = self.me()?;
                let p = ParsedVault::parse(&file).map_err(e)?;
                let mut v = p.unlock_member(&me).map_err(|err| match err {
                    vault_core::Error::NotFound => "you are not a member of this shared collection yet: \
                         send your sharing card to its owner and ask them to add you, then use a new link"
                        .to_string(),
                    err => e(err),
                })?;
                let c = v.collection().map_err(e)?;
                v.set_device(self.device);
                let j = Joined {
                    id: v.vault_id(),
                    owner: c.owner,
                    name: c.name.clone(),
                    device,
                };
                let mut list = self.joined();
                list.retain(|x| x.id != j.id);
                list.push(j.clone());
                self.shared.open.remove(&j.id);
                self.shared.create(j, v, &file)?;
                self.set_joined(&list)?;
                Ok(self.collections())
            }
            Request::CollectionLeave { id } => {
                // The owner deleting it keeps the items: they come back
                // into the owner's own vault first. A member leaving gives
                // up what was never theirs.
                let owner = self.joined().iter().any(|j| {
                    j.id == id
                        && self
                            .identity()
                            .is_some_and(|(me, _)| j.owner == me.public().fingerprint())
                });
                if owner && let Ok(v) = self.shared.vault_mut(&id) {
                    let items: Vec<_> = v.item_ids().collect();
                    let mut moved = Vec::new();
                    for i in &items {
                        let data = v.get_item(i).map_err(e)?;
                        // A system record belongs to the collection it is
                        // in: a member could otherwise plant one in the
                        // owner's vault, where nothing can remove it.
                        if !is_system_record(&data) {
                            moved.push((*i, data));
                        }
                    }
                    let mine = self.vault.as_mut().ok_or("locked")?;
                    for (i, data) in &moved {
                        mine.put_item(rng, i, data).map_err(e)?;
                    }
                    if !moved.is_empty() {
                        self.save_at(None)?;
                    }
                }
                let mut list = self.joined();
                list.retain(|x| x.id != id);
                self.set_joined(&list)?;
                let _ = std::fs::remove_dir_all(self.shared.dir(&id));
                if let Some((me, _)) = self.identity() {
                    self.shared.load(list, &me);
                }
                Ok(self.collections())
            }
            Request::MoveItem { id, to } => {
                let from = self.place(&id)?;
                if from == to {
                    return Ok(Response::ItemSaved { id });
                }
                let data = self.vault_at(from)?.get_item(&id).map_err(e)?;
                // Only items move: a system record (or anything else that
                // does not decode) stays where the vault put it.
                ItemData::from_bytes(&data).map_err(e)?;
                self.vault_at(to)?.put_item(rng, &id, &data).map_err(e)?;
                self.save_at(to)?;
                self.vault_at(from)?.remove_item(&id).map_err(e)?;
                self.save_at(from)?;
                Ok(Response::ItemSaved { id })
            }
            _ => Err("not a sharing request".into()),
        }
    }

    fn status(&self) -> StatusInfo {
        StatusInfo {
            initialized: self.store.exists(),
            unlocked: self.vault.is_some(),
            generation: self.vault.as_ref().map(Vault::generation),
            rollback_detected: self.rollback,
            idle_lock_in: self.vault.as_ref().map(|_| {
                self.idle
                    .saturating_sub(self.last_activity.elapsed())
                    .as_secs()
            }),
            passkeys_ready: self.passkeys_ready(),
            quick_unlock: QuickUnlockInfo {
                supported: self.hw.presence.is_some(),
                hours: self.quick_hours,
                until: self
                    .parked
                    .as_ref()
                    .filter(|_| self.vault.is_none() && self.quick_open())
                    .and(self.quick_until)
                    .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
                    .map(|d| d.as_secs()),
            },
            sync: self.sync.as_ref().map(|s| SyncInfo {
                path: s.folder.path().display().to_string(),
                last_sync: s.last_sync,
                error: s.error.clone(),
                conflicts: s.conflicts,
                other_copies: s.other_copies.iter().cloned().collect(),
            }),
        }
    }

    fn init(&mut self, password: &str, client_name: &str) -> R<Response> {
        if self.store.exists() {
            return Err("a vault already exists".into());
        }
        check_new_password(password)?;
        let rng = &mut OsRandom;
        let mut v = Vault::new(rng).map_err(e)?;
        let pw_slot = v
            .add_password_slot(
                rng,
                Factor::PasswordOnly,
                self.cost,
                password,
                None,
                "password",
            )
            .map_err(e)?;
        let (rc_slot, code) = v.add_recovery_slot(rng, "recovery code").map_err(e)?;
        let bytes = v.to_bytes(rng).map_err(e)?;
        // Test-unlock both slots from the encoded bytes before writing (6.1).
        let parsed = ParsedVault::parse(&bytes).map_err(e)?;
        parsed
            .unlock(
                &pw_slot,
                &Unlock::Password {
                    password,
                    hw_key: None,
                },
            )
            .map_err(e)?;
        parsed
            .unlock(
                &rc_slot,
                &Unlock::Recovery {
                    code: code.as_str(),
                },
            )
            .map_err(e)?;
        self.store.write(&bytes).map_err(|e| e.to_string())?;
        self.store
            .record_generation(&v.vault_id(), v.generation())
            .map_err(|e| e.to_string())?;
        let t = token(rng)?;
        self.store
            .add_client(client_name, ClientScope::Full, &t)
            .map_err(|e| e.to_string())?;
        v.set_device(self.device);
        self.vault = Some(v);
        // Creating has no token either: without this, a daemon that had been
        // idle locks the new vault at once and the recovery code is lost.
        self.last_activity = Instant::now();
        self.rollback = false;
        if let Some(s) = &mut self.sync
            && let Err(err) = s.folder.write(&bytes)
        {
            s.error = Some(format!("could not write the synced copy: {err}"));
            s.pending = true;
        }
        Ok(Response::Initialized {
            recovery_code: Zeroizing::new(code.as_str().to_owned()),
            token: t,
        })
    }

    /// Unlock with the first slot the method fits. Rate limited.
    fn prove(&mut self, method: &UnlockMethod) -> R<Vault> {
        if matches!(method, UnlockMethod::Hello) {
            return Err(format!(
                "{} only re-opens a vault locked on this computer; \
                 use your password or another full unlock method here",
                vault_hw::PRESENCE_NAME
            ));
        }
        if let Some(t) = self.next_attempt
            && Instant::now() < t
        {
            return Err(format!(
                "too many failed attempts; try again in {} s",
                (t - Instant::now()).as_secs() + 1
            ));
        }
        self.join_from_sync();
        let parsed = ParsedVault::parse(
            &self
                .store
                .read()
                .map_err(|_| "no vault; run `vault init`")?,
        )
        .map_err(e)?;
        let last = match self.open_parsed(&parsed, method) {
            Ok(v) => {
                self.failures = 0;
                self.next_attempt = None;
                self.check_rollback(&v);
                return Ok(v);
            }
            Err((m, false)) => return Err(m),
            Err((m, true)) => m,
        };
        self.note_failed_unlock(activity::factor_of(method), parsed.vault_id());
        self.failures += 1;
        if self.failures > FREE_ATTEMPTS {
            let wait =
                Duration::from_secs(1 << (self.failures - FREE_ATTEMPTS).min(9)).min(MAX_BACKOFF);
            self.next_attempt = Some(Instant::now() + wait);
        }
        Err(last)
    }

    /// Unlock with the first slot `method` fits. On failure, also says
    /// whether it counts as a wrong guess.
    fn open_parsed(
        &self,
        parsed: &ParsedVault,
        method: &UnlockMethod,
    ) -> Result<Vault, (String, bool)> {
        // Old Windows TPM slots (`VWTPM1`) no longer unlock; trying one is
        // not a wrong guess.
        let (old, candidates): (Vec<KeyslotMeta>, Vec<KeyslotMeta>) = parsed
            .slots()
            .filter(|m| fits(&m.factor, method))
            .cloned()
            .partition(|m| m.factor.is_old_windows_tpm());
        if candidates.is_empty() {
            return Err((
                if old.is_empty() {
                    "no slot of that kind is enrolled".into()
                } else {
                    vault_hw::OLD_WIN_TPM_REFUSED.into()
                },
                false,
            ));
        }
        let mut last = String::from("wrong password or factor");
        for meta in &candidates {
            let cred = match self.credential(&meta.factor, method) {
                Ok(c) => c,
                Err(m) => {
                    last = m;
                    continue;
                }
            };
            match parsed.unlock(&meta.id, &cred.as_unlock()) {
                Ok(v) => return Ok(v),
                Err(vault_core::Error::WrongFactor) => {}
                Err(err) => return Err((e(err), false)),
            }
        }
        Err((last, true))
    }

    fn check_rollback(&mut self, v: &Vault) {
        let seen = self.store.last_generation(&v.vault_id());
        self.rollback = v.generation() < seen;
        if !self.rollback {
            let _ = self.store.record_generation(&v.vault_id(), v.generation());
        }
    }

    /// Build the credential for one slot, running the hardware factor.
    fn credential(&self, factor: &Factor, method: &UnlockMethod) -> R<Cred> {
        Ok(match (factor, method) {
            (Factor::PasswordOnly, UnlockMethod::Password { password }) => {
                Cred::Password(password.clone(), None)
            }
            (
                Factor::PasswordFido2 {
                    credential_id,
                    rp_id,
                    prf_input,
                    require_uv,
                },
                UnlockMethod::Fido2 { password, pin },
            ) => {
                // Every slot's password has 8 or more characters, so a
                // shorter one can't open it: don't ask for a PIN and touch.
                check_password(password)?;
                let dev = self
                    .hw
                    .fido2
                    .as_ref()
                    .ok_or("FIDO2 support is not built in")?;
                let hw = dev.hmac_secret(
                    rp_id,
                    credential_id,
                    prf_input,
                    pin.as_deref().map(|s| s.as_str()),
                    *require_uv,
                )?;
                Cred::Password(password.clone(), Some(hw))
            }
            (
                Factor::PasswordTpm {
                    blob, pcr_policy, ..
                },
                UnlockMethod::Tpm { password, pin },
            ) => {
                if vault_hw::tpm_blob_is_classical(blob) {
                    return Err(vault_hw::OLD_WIN_TPM_REFUSED.into());
                }
                let dev = self.hw.tpm.as_ref().ok_or_else(|| {
                    format!("{} support is not built in", vault_hw::DEVICE_CHIP_NAME)
                })?;
                let hw = dev.unseal(
                    blob,
                    pin.as_deref().map(|s| s.as_str()),
                    pcr_policy.is_some(),
                )?;
                Cred::Password(password.clone(), Some(hw))
            }
            (
                Factor::PasswordFido2 { .. },
                UnlockMethod::Passkey {
                    password,
                    prf_output,
                    ..
                },
            ) => {
                check_password(password)?;
                Cred::Password(password.clone(), Some(prf_key(prf_output)?))
            }
            (Factor::Recovery, UnlockMethod::Recovery { code }) => Cred::Recovery(code.clone()),
            _ => return Err("that method does not fit this slot".into()),
        })
    }

    fn vault(&mut self) -> R<&mut Vault> {
        self.vault
            .as_mut()
            .ok_or_else(|| "vault is locked; run `vault unlock`".into())
    }

    /// Encode and write the unlocked vault. Refused after a rollback.
    fn save(&mut self) -> R<()> {
        self.page_cache.clear();
        if self.rollback {
            return Err("the vault file is older than one this daemon saw before (possible rollback); writes are refused".into());
        }
        // Take in what other devices wrote first, so it is not overwritten.
        let _ = self.pull(None, false);
        self.put_log();
        let v = self.vault.as_mut().ok_or("vault is locked")?;
        let bytes = v.to_bytes(&mut OsRandom).map_err(e)?;
        // The device key is sealed under the new vault key first, keeping the
        // old file until the vault is saved.
        self.reseal_device_key();
        self.store.write(&bytes).map_err(|e| e.to_string())?;
        self.file_digest = self.store.file_digest();
        self.reseal_done();
        self.log_written();
        let v = self.vault.as_mut().ok_or("vault is locked")?;
        self.store
            .record_generation(&v.vault_id(), v.generation())
            .map_err(|e| e.to_string())?;
        if let Some(s) = &mut self.sync
            && !s.blocked
        {
            match s.folder.write(&bytes) {
                Ok(()) => {
                    s.last_sync = Some(now());
                    s.pending = false;
                }
                Err(err) => {
                    s.error = Some(format!("could not write the synced copy: {err}"));
                    s.pending = true;
                }
            }
        }
        Ok(())
    }

    /// After adding a slot: re-read the file and unlock it with the new slot.
    fn test_unlock(&self, id: &SlotId, cred: &Unlock<'_>) -> R<()> {
        let parsed =
            ParsedVault::parse(&self.store.read().map_err(|e| e.to_string())?).map_err(e)?;
        parsed
            .unlock(id, cred)
            .map(|_| ())
            .map_err(|err| format!("new slot failed its test unlock: {err}"))
    }

    /// An item that is not in the trash. Everything that lists, fills or
    /// uses items goes through here, so a trashed item is never offered.
    fn item(&mut self, id: &ItemId) -> R<ItemData> {
        let it = self.raw_item(id)?;
        if it.trashed_at().is_some() {
            return Err("that item is in the trash".into());
        }
        Ok(it)
    }

    /// An item, trashed or not.
    fn raw_item(&mut self, id: &ItemId) -> R<ItemData> {
        let place = self.place(id)?;
        let bytes = self.vault_at(place)?.get_item(id).map_err(e)?;
        ItemData::from_bytes(&bytes).map_err(e)
    }

    fn write_item(&mut self, id: &ItemId, item: &ItemData) -> R<()> {
        let place = self.place(id)?;
        self.vault_at(place)?
            .put_item(&mut OsRandom, id, &item.to_bytes())
            .map_err(e)?;
        self.save_at(place)
    }

    /// Every item ID, the person's own first, then each shared collection's,
    /// with the collection (ID and name).
    fn all_ids(&mut self) -> R<Vec<(ItemId, InCollection)>> {
        let mut out: Vec<_> = self.vault()?.item_ids().map(|i| (*i, None)).collect();
        for (cid, o) in &self.shared.open {
            let Some(v) = &o.vault else { continue };
            let name = v
                .collection()
                .map_or_else(|_| o.joined.name.clone(), |c| c.name);
            out.extend(v.item_ids().map(|i| (*i, Some((*cid, name.clone())))));
        }
        Ok(out)
    }

    /// Items in the trash, newest first.
    fn trash(&mut self) -> R<Vec<(ItemId, ItemData, u64)>> {
        let ids = self.all_ids()?;
        let mut out = Vec::new();
        for (id, _) in ids {
            let Ok(it) = self.raw_item(&id) else { continue };
            if let Some(t) = it.trashed_at() {
                out.push((id, it, t));
            }
        }
        out.sort_by_key(|(_, _, t)| std::cmp::Reverse(*t));
        Ok(out)
    }

    /// Delete for good what has been in the trash for more than
    /// [`vault_core::item::TRASH_DAYS`] days.
    fn purge_old_trash(&mut self) -> R<()> {
        let limit = now().saturating_sub(vault_core::item::TRASH_DAYS * 86_400);
        let old: Vec<ItemId> = self
            .trash()?
            .into_iter()
            .filter(|(_, _, t)| *t < limit)
            .map(|(id, _, _)| id)
            .collect();
        if old.is_empty() {
            return Ok(());
        }
        for id in &old {
            self.delete_item_for_good(id)?;
        }
        Ok(())
    }

    fn fillable(&mut self, id: &ItemId, origin: &str) -> R<ItemData> {
        let item = self.item(id)?;
        if item.kind != ItemKind::Login || !item.urls.iter().any(|u| may_fill(u, origin)) {
            return Err("this item is not bound to that site".into());
        }
        match self.page_warning(origin)? {
            // The item is this page's own site's (`may_fill`); another
            // site's login is never filled on a lookalike.
            None | Some(PageWarning::Lookalike { .. }) => Ok(item),
            // An IP address, plain http or mixed alphabets: only a login
            // saved for exactly this origin.
            Some(w) => {
                let exact = Origin::parse(origin).is_some_and(|page| {
                    item.urls
                        .iter()
                        .any(|u| Origin::parse(&u.url).as_ref() == Some(&page))
                });
                if exact { Ok(item) } else { Err(refusal(&w)) }
            }
        }
    }

    /// What [`phishing::check_page`] says about a page, against the URLs
    /// of every saved login; kept for [`PAGE_CACHE_FOR`].
    fn page_warning(&mut self, origin: &str) -> R<Option<PageWarning>> {
        if let Some((at, w)) = self.page_cache.get(origin)
            && at.elapsed() < PAGE_CACHE_FOR
        {
            return Ok(w.clone());
        }
        let mut urls = Vec::new();
        for (id, _) in self.all_ids()? {
            let Ok(it) = self.item(&id) else { continue };
            if it.kind == ItemKind::Login {
                urls.extend(it.urls.iter().map(|u| u.url.clone()));
            }
        }
        let w = phishing::check_page(origin, urls.iter().map(String::as_str))?;
        if self.page_cache.len() >= PAGE_CACHE_MAX {
            self.page_cache.clear();
        }
        self.page_cache
            .insert(origin.to_owned(), (Instant::now(), w.clone()));
        Ok(w)
    }

    /// [`Self::page_warning`] for a client's `CheckPage`: what is not in
    /// the cache counts against the page check limits.
    fn check_page(&mut self, origin: &str) -> R<Option<PageWarning>> {
        let cached = self
            .page_cache
            .get(origin)
            .is_some_and(|(at, _)| at.elapsed() < PAGE_CACHE_FOR);
        if !cached
            && !self
                .check_limit
                .allow(&phishing::site_key(origin), Instant::now())
        {
            return Err("too many page checks; try again in a minute".into());
        }
        self.page_warning(origin)
    }

    /// The site of a login saved for another site whose password is
    /// `typed`; `None` when there is none, or when the same password is
    /// saved for this page's own site too (reused on purpose). On a page
    /// that looks like another saved site, that site's password is always
    /// reported, saved here too or not.
    fn reused_elsewhere(&mut self, origin: &str, typed: &str) -> R<Option<String>> {
        if !self
            .reuse_limit
            .allow(&phishing::site_key(origin), Instant::now())
        {
            return Err("too many password checks; try again in a minute".into());
        }
        let page = Origin::parse(origin).ok_or("that is not a web page")?;
        if typed.is_empty() {
            return Ok(None);
        }
        let imitated = match self.page_warning(origin)? {
            Some(PageWarning::Lookalike { saved, .. }) => Some(saved),
            _ => None,
        };
        let typed = phishing::Reuse::new(typed);
        let (mut elsewhere, mut here, mut imitated_hit) = (None, false, false);
        // Every login is compared, match or not, so the time taken says
        // nothing about where a match is.
        for (id, _) in self.all_ids()? {
            let Ok(it) = self.item(&id) else { continue };
            if it.kind != ItemKind::Login || it.password.is_empty() {
                continue;
            }
            let same = typed.matches(&it.password);
            if it.urls.iter().any(|u| phishing::same_site(&page, &u.url)) {
                here |= same;
            } else if same {
                let site = it.urls.iter().find_map(|u| phishing::site_name(&u.url));
                imitated_hit |= site.is_some() && site == imitated;
                if elsewhere.is_none() {
                    elsewhere = site;
                }
            }
        }
        if imitated_hit {
            return Ok(imitated);
        }
        Ok(elsewhere.filter(|_| !here))
    }

    /// `Request::Health`, first half, all at once (used where the daemon lock
    /// is held anyway). The server instead takes the pieces below in small
    /// steps with the lock released in between (see `healthjob`).
    pub fn begin_health(&mut self) -> R<HealthJob> {
        let ids = self.health_ids()?;
        let logins = self.health_logins(&ids)?;
        Ok(HealthJob {
            logins,
            dir: self.health_dir(),
        })
    }

    /// The ids of every item, to be decrypted in steps by [`Self::health_logins`].
    pub fn health_ids(&mut self) -> R<Vec<ItemId>> {
        Ok(self.all_ids()?.into_iter().map(|(id, _)| id).collect())
    }

    /// Decrypt those of `ids` that are logins not in the trash. Fails if the
    /// vault has been locked meanwhile, so a report is never made from part
    /// of the items. The result is `ItemData`, wiped when dropped; no other
    /// copy of a password is made.
    pub fn health_logins(&mut self, ids: &[ItemId]) -> R<Vec<(ItemId, ItemData)>> {
        self.vault()?;
        let mut logins = Vec::new();
        for id in ids {
            let Ok(it) = self.item(id) else { continue };
            if it.kind == ItemKind::Login {
                logins.push((*id, it));
            }
        }
        Ok(logins)
    }

    /// Where the breach list lives (next to the vault file).
    pub fn health_dir(&self) -> PathBuf {
        self.store
            .vault_path()
            .parent()
            .unwrap_or(Path::new("."))
            .to_path_buf()
    }

    fn summaries(&mut self, keep: impl Fn(&ItemData) -> bool) -> R<Vec<ItemSummary>> {
        let ids = self.all_ids()?;
        let mut out = Vec::new();
        for (id, collection) in ids {
            let Ok(it) = self.item(&id) else { continue };
            if keep(&it) {
                out.push(ItemSummary {
                    id,
                    kind: it.kind,
                    title: it.title.clone(),
                    subtitle: it.subtitle(),
                    urls: it.urls.iter().map(|u| u.url.clone()).collect(),
                    has_totp: it.totp.is_some(),
                    // `key` marks SSH and OpenPGP keys; a passkey is its
                    // own kind of item.
                    key: ssh_or_pgp(&it).map(describe_key),
                    key_confirm: ssh_or_pgp(&it).is_some_and(KeyData::confirm),
                    reauth: it.reauth(),
                    collection,
                });
            }
        }
        out.sort_by_key(|s| s.title.to_lowercase());
        Ok(out)
    }

    fn unlocked(&mut self, req: Request, who: GrantWho) -> R<Response> {
        let rng = &mut OsRandom;
        match req {
            Request::ListSlots => {
                let v = self.vault()?;
                let has_hardware = v.slots().any(|m| {
                    matches!(
                        m.factor,
                        Factor::PasswordFido2 { .. } | Factor::PasswordTpm { .. }
                    )
                });
                Ok(Response::Slots(
                    v.slots()
                        .map(|m| SlotInfo {
                            id: m.id,
                            kind: kind(&m.factor).into(),
                            label: v.slot_label(&m.id).unwrap_or("").into(),
                            warning: slot_warning(&m.factor).or_else(|| {
                                (has_hardware && m.factor == Factor::PasswordOnly).then(|| {
                                    "opens the vault with the password alone, without your \
                                     security key or TPM; remove it if you want a device or \
                                     key to always be needed"
                                        .into()
                                })
                            }),
                        })
                        .collect(),
                ))
            }
            Request::AddPasswordSlot { password, label } => {
                check_new_password(&password)?;
                let cost = self.cost;
                let id = self
                    .vault()?
                    .add_password_slot(rng, Factor::PasswordOnly, cost, &password, None, &label)
                    .map_err(e)?;
                self.save()?;
                self.test_unlock(
                    &id,
                    &Unlock::Password {
                        password: &password,
                        hw_key: None,
                    },
                )?;
                Ok(Response::SlotAdded {
                    id,
                    recovery_code: None,
                })
            }
            Request::AddFido2Slot {
                password,
                pin,
                require_uv,
                label,
            } => {
                check_password(&password)?;
                self.vault()?;
                let dev = self
                    .hw
                    .fido2
                    .as_ref()
                    .ok_or("FIDO2 support is not built in")?;
                let pin = pin.as_deref().map(|s| s.as_str());
                let credential_id = dev.enroll(RP_ID, pin, require_uv)?;
                let mut prf_input = [0u8; 32];
                rng.fill(&mut prf_input).map_err(e)?;
                let hw = dev.hmac_secret(RP_ID, &credential_id, &prf_input, pin, require_uv)?;
                let factor = Factor::PasswordFido2 {
                    credential_id,
                    rp_id: RP_ID.into(),
                    prf_input,
                    require_uv,
                };
                let cost = self.cost;
                let id = self
                    .vault()?
                    .add_password_slot(rng, factor, cost, &password, Some(&hw), &label)
                    .map_err(e)?;
                self.save()?;
                self.test_unlock(
                    &id,
                    &Unlock::Password {
                        password: &password,
                        hw_key: Some(&hw),
                    },
                )?;
                Ok(Response::SlotAdded {
                    id,
                    recovery_code: None,
                })
            }
            Request::AddPasskeySlot {
                password,
                credential_id,
                prf_input,
                prf_output,
                label,
            } => {
                check_password(&password)?;
                if credential_id.is_empty() {
                    return Err("the passkey has no credential ID".into());
                }
                let hw = prf_key(&prf_output)?;
                // Phones always verify the user, so the slot checks UV.
                let factor = Factor::PasswordFido2 {
                    credential_id,
                    rp_id: RP_ID.into(),
                    prf_input,
                    require_uv: true,
                };
                let cost = self.cost;
                let id = self
                    .vault()?
                    .add_password_slot(rng, factor, cost, &password, Some(&hw), &label)
                    .map_err(e)?;
                self.save()?;
                self.test_unlock(
                    &id,
                    &Unlock::Password {
                        password: &password,
                        hw_key: Some(&hw),
                    },
                )?;
                Ok(Response::SlotAdded {
                    id,
                    recovery_code: None,
                })
            }
            Request::AddTpmSlot {
                password,
                pin,
                bind_pcr7,
                label,
            } => {
                check_password(&password)?;
                self.vault()?;
                let dev = self.hw.tpm.as_ref().ok_or_else(|| {
                    format!("{} support is not built in", vault_hw::DEVICE_CHIP_NAME)
                })?;
                let pin = pin.as_deref().map(|s| s.as_str());
                let mut secret = Zeroizing::new([0u8; 32]);
                rng.fill(&mut secret[..]).map_err(e)?;
                let blob = dev.seal(&secret, pin, bind_pcr7)?;
                let hw = dev.unseal(&blob, pin, bind_pcr7)?;
                if !hw.ct_eq(&secret) {
                    return Err(format!(
                        "the {} returned a different secret than it sealed",
                        vault_hw::DEVICE_CHIP_NAME
                    ));
                }
                let factor = Factor::PasswordTpm {
                    blob,
                    pcr_policy: bind_pcr7.then(|| PcrPolicy {
                        bank: 1,
                        pcrs: vec![7],
                    }),
                    has_pin: pin.is_some_and(|p| !p.is_empty()),
                };
                let cost = self.cost;
                let id = self
                    .vault()?
                    .add_password_slot(rng, factor, cost, &password, Some(&hw), &label)
                    .map_err(e)?;
                self.save()?;
                self.test_unlock(
                    &id,
                    &Unlock::Password {
                        password: &password,
                        hw_key: Some(&hw),
                    },
                )?;
                Ok(Response::SlotAdded {
                    id,
                    recovery_code: None,
                })
            }
            Request::AddRecoverySlot { label } => {
                let (id, code) = self.vault()?.add_recovery_slot(rng, &label).map_err(e)?;
                self.save()?;
                self.test_unlock(
                    &id,
                    &Unlock::Recovery {
                        code: code.as_str(),
                    },
                )?;
                Ok(Response::SlotAdded {
                    id,
                    recovery_code: Some(Zeroizing::new(code.as_str().to_owned())),
                })
            }
            Request::RecoverySheetBegin { label } => {
                if self.pending_sheet.is_some() {
                    return Err("an emergency sheet already waits for confirmation".into());
                }
                // The label marks the slot as a sheet's, so that confirming
                // a later sheet removes it and nothing else.
                let label = if label.is_empty() {
                    SHEET_LABEL.to_owned()
                } else {
                    format!("{SHEET_LABEL}: {label}")
                };
                let (id, code) = self.vault()?.add_recovery_slot(rng, &label).map_err(e)?;
                self.save()?;
                self.test_unlock(
                    &id,
                    &Unlock::Recovery {
                        code: code.as_str(),
                    },
                )?;
                self.pending_sheet = Some(id);
                Ok(Response::SlotAdded {
                    id,
                    recovery_code: Some(Zeroizing::new(code.as_str().to_owned())),
                })
            }
            Request::RecoverySheetConfirm => {
                let Some(new) = self.pending_sheet else {
                    return Err("no emergency sheet waits for confirmation".into());
                };
                // Locked: the sheet keeps waiting for an unlock.
                // Only earlier sheets go. Other recovery codes (the one from
                // when the vault was made, any added by hand) stay.
                let v = self.vault()?;
                let old: Vec<SlotId> = v
                    .slots()
                    .filter(|m| {
                        m.id != new
                            && matches!(m.factor, Factor::Recovery)
                            && v.slot_label(&m.id).is_some_and(is_sheet_label)
                    })
                    .map(|m| m.id)
                    .collect();
                if !old.is_empty() {
                    let _ = self.store.snapshot("remove-slot");
                    for id in &old {
                        self.vault()?.remove_slot(id).map_err(e)?;
                    }
                    self.save()?;
                }
                self.pending_sheet = None;
                Ok(Response::Ok)
            }
            Request::UpdatePgpPreferences { id } => {
                let mut item = self.item(&id)?;
                let Some(KeyData::OpenPgp { tsk, .. }) = item.key.as_mut() else {
                    return Err("this item has no OpenPGP key".into());
                };
                if let Some(updated) = pgp::update_preferences(tsk)? {
                    *tsk = updated;
                    item.modified = now();
                    self.vault()?
                        .put_item(rng, &id, &item.to_bytes())
                        .map_err(e)?;
                    self.save()?;
                }
                let Some(KeyData::OpenPgp { tsk, .. }) = &item.key else {
                    unreachable!()
                };
                Ok(Response::PublicKey(pgp::public_armored(tsk)?))
            }
            Request::ActivityAll => {
                let (devices, vault_id) = self.activity_all()?;
                Ok(Response::ActivityAll { vault_id, devices })
            }
            Request::ActivitySettings => self.activity_settings(),
            Request::SetActivitySettings {
                full_detail,
                keep_days,
                proof,
            } => self.set_activity_settings(full_detail, keep_days, proof),
            Request::Activity { limit } => Ok(Response::Activity(
                self.store.activity((limit as usize).clamp(1, 500)),
            )),
            Request::Snapshots => Ok(Response::Snapshots(
                self.store
                    .snapshots()
                    .into_iter()
                    .map(|f| vault_ipc::SnapshotInfo {
                        name: f.name,
                        taken: f.taken,
                        size: f.size,
                    })
                    .collect(),
            )),
            Request::ExportVault { snapshot } => {
                self.vault()?;
                // The export releases every item's secrets: check each "ask
                // again" item (item-reauth.md 5.4).
                for (id, it) in self.items_where(|it| it.reauth())? {
                    self.ensure_reauth(who, id, &it, "export the whole vault")?;
                }
                let bytes = match snapshot {
                    Some(name) => self.store.read_snapshot(&name),
                    None => self.store.read_vault_file(),
                };
                Ok(Response::Bytes(bytes.map_err(|e| e.to_string())?))
            }
            Request::RemoveSlot { slot } => {
                let _ = self.store.snapshot("remove-slot");
                self.vault()?.remove_slot(&slot).map_err(e)?;
                if self.pending_sheet.is_some_and(|new| new == slot) {
                    // Removing the sheet's slot abandons the sheet
                    // (emergency-sheet.md 9).
                    self.pending_sheet = None;
                }
                self.save()?;
                Ok(Response::Ok)
            }
            Request::Revoke { keep } => {
                let _ = self.store.snapshot("revoke");
                let metas: Vec<KeyslotMeta> = self.vault()?.slots().cloned().collect();
                let mut creds = Vec::with_capacity(keep.len());
                for (id, method) in &keep {
                    let meta = metas.iter().find(|m| &m.id == id).ok_or("no such slot")?;
                    if meta.factor.is_old_windows_tpm() {
                        return Err(vault_hw::OLD_WIN_TPM_NOT_KEPT.into());
                    }
                    creds.push((*id, self.credential(&meta.factor, method)?));
                }
                let pairs: Vec<(SlotId, Unlock<'_>)> =
                    creds.iter().map(|(id, c)| (*id, c.as_unlock())).collect();
                let v = self.vault.as_mut().ok_or("vault is locked")?;
                let removed = v.revoke(rng, &pairs).map_err(e)?;
                drop(pairs);
                if self.pending_sheet.is_some_and(|new| removed.contains(&new)) {
                    // Revoking the sheet's slot abandons the sheet.
                    self.pending_sheet = None;
                }
                self.save()?;
                let old_windows_removed = removed
                    .iter()
                    .filter(|id| {
                        metas
                            .iter()
                            .any(|m| &m.id == *id && m.factor.is_old_windows_tpm())
                    })
                    .copied()
                    .collect();
                Ok(Response::Revoked {
                    removed,
                    old_windows_removed,
                })
            }
            req @ (Request::SharingIdentity { .. }
            | Request::Collections
            | Request::CollectionCreate { .. }
            | Request::CollectionAddMember { .. }
            | Request::CollectionRemoveMember { .. }
            | Request::CollectionJoin { .. }
            | Request::CollectionLeave { .. }
            | Request::MoveItem { .. }) => self.sharing(req),
            Request::ListItems => {
                let _ = self.purge_old_trash();
                Ok(Response::Items(self.summaries(|_| true)?))
            }
            Request::ListTrash => {
                let _ = self.purge_old_trash();
                let keep = vault_core::item::TRASH_DAYS * 86_400;
                Ok(Response::Trash(
                    self.trash()?
                        .into_iter()
                        .map(|(id, it, t)| vault_ipc::TrashedItem {
                            id,
                            kind: it.kind,
                            title: it.title.clone(),
                            subtitle: it.subtitle(),
                            trashed_at: t,
                            purge_at: t + keep,
                        })
                        .collect(),
                ))
            }
            Request::RestoreItem { id } => {
                let mut item = self.raw_item(&id)?;
                if item.trashed_at().is_none() {
                    return Err("that item is not in the trash".into());
                }
                item.set_trashed(None);
                self.write_item(&id, &item)?;
                Ok(Response::Ok)
            }
            Request::PurgeItem { id } => {
                if self.raw_item(&id)?.trashed_at().is_none() {
                    return Err("only an item in the trash can be deleted for good".into());
                }
                self.vault()?.remove_item(&id).map_err(e)?;
                self.save()?;
                Ok(Response::Ok)
            }
            Request::EmptyTrash => {
                let ids: Vec<ItemId> = self.trash()?.into_iter().map(|(id, _, _)| id).collect();
                for id in &ids {
                    self.vault()?.remove_item(id).map_err(e)?;
                }
                if !ids.is_empty() {
                    self.save()?;
                }
                Ok(Response::Ok)
            }
            Request::Devices => Ok(Response::Devices(self.devices()?)),
            Request::DeviceRename { name } => {
                let name = name.trim();
                if !registry::name_ok(name) {
                    return Err(
                        "a device name is 1 to 64 bytes, with no control or invisible characters"
                            .into(),
                    );
                }
                if self.device_key.is_none() {
                    return Err("this device has no device key yet; unlock again".into());
                }
                self.publish_device_record(Some(name))?;
                Ok(Response::Ok)
            }
            Request::Health => Ok(Response::Health(self.begin_health()?.run())),
            Request::Sends => {
                let list = self.sends()?;
                // Listing sends releases what they carry: check each source
                // item that asks again (item-reauth.md 5.4).
                for s in &list {
                    if let Some(w) = &s.what
                        && let Ok(it) = self.item(&w.item)
                    {
                        self.ensure_reauth(who, w.item, &it, "show the send")?;
                    }
                }
                Ok(Response::Sends(list))
            }
            Request::SendsUpdate { add, remove } => {
                for s in &add {
                    if let Some(w) = &s.what
                        && let Ok(it) = self.item(&w.item)
                    {
                        self.ensure_reauth(who, w.item, &it, "change the send")?;
                    }
                }
                self.sends_update(add, &remove)
            }
            Request::PasswordHistory { id } => {
                let item = self.item(&id)?;
                self.ensure_reauth(who, id, &item, "its password history")?;
                Ok(Response::History(
                    item.password_history()
                        .into_iter()
                        .map(|(t, p)| (t, p.to_owned().into()))
                        .collect(),
                ))
            }
            Request::GetItem { id } => {
                let item = self.item(&id)?;
                self.ensure_reauth(who, id, &item, "show it")?;
                Ok(Response::Item {
                    item: without_key(item),
                    id,
                })
            }
            // Keys change only through the key requests: an edited item
            // keeps its key, and a new one starts without.
            Request::PutItem { id, item } => Ok(Response::ItemSaved {
                id: self.put_item(id, item)?,
            }),
            Request::DeleteItem { id } => {
                self.delete_item(&id)?;
                Ok(Response::Ok)
            }
            Request::FindForOrigin { origin } => Ok(Response::Items(self.summaries(|it| {
                it.kind == ItemKind::Login && it.urls.iter().any(|u| may_fill(u, &origin))
            })?)),
            Request::FormItems { origin } => {
                form_origin(&origin)?;
                Ok(Response::Items(self.summaries(|it| {
                    matches!(it.kind, ItemKind::Card | ItemKind::Identity)
                })?))
            }
            Request::IdentityForFill { id, origin } => {
                form_origin(&origin)?;
                let item = self.item(&id)?;
                if item.kind != ItemKind::Identity {
                    return Err("that item is not an identity".into());
                }
                self.ensure_reauth_fill(who, id, &item, "fill the form")?;
                Ok(Response::Item {
                    item: item.for_form_fill(),
                    id,
                })
            }
            Request::CardForFill { .. } => {
                Err("filling a card goes through the server's confirmation prompt".into())
            }
            Request::SearchForFill { query } => {
                let q = query.trim().to_lowercase();
                if q.is_empty() {
                    return Err("type something to search for".into());
                }
                let mut found = self.summaries(|it| {
                    it.kind == ItemKind::Login
                        && (it.title.to_lowercase().contains(&q)
                            || it.username.to_lowercase().contains(&q)
                            || it.urls.iter().any(|u| u.url.to_lowercase().contains(&q)))
                })?;
                found.truncate(SEARCH_LIMIT);
                Ok(Response::Items(found))
            }
            Request::GetForFillElsewhere { .. } | Request::SaveLogin { .. } => {
                Err("this goes through the server's confirmation window".into())
            }
            Request::CheckPage { origin } => Ok(Response::PageCheck(self.check_page(&origin)?)),
            Request::CheckReuse { origin, password } => {
                Ok(Response::Reused(self.reused_elsewhere(&origin, &password)?))
            }
            Request::PasskeyCreate { .. } | Request::PasskeyGet { .. } => {
                Err("passkeys go through the server's confirmation window".into())
            }
            Request::GetForFill { id, origin } => {
                let item = self.fillable(&id, &origin)?;
                self.ensure_reauth_fill(who, id, &item, "fill the site")?;
                Ok(Response::Item {
                    item: without_key(item),
                    id,
                })
            }
            Request::Totp { id } => {
                let item = self.item(&id)?;
                self.ensure_reauth(who, id, &item, "show a code")?;
                totp(&item)
            }
            Request::TotpForFill { id, origin } => {
                let item = self.fillable(&id, &origin)?;
                self.ensure_reauth_fill(who, id, &item, "show a code")?;
                totp(&item)
            }
            Request::Import { format, data } => {
                let _ = self.store.snapshot("import");
                let t = now();
                let items = match format {
                    ImportFormat::BitwardenJson => {
                        vault_import::bitwarden_json(&data, t).map(|(i, _)| i)
                    }
                    ImportFormat::BrowserCsv => vault_import::browser_csv(&data, t),
                    ImportFormat::ZohoCsv => vault_import::zoho_csv(&data, t),
                }
                .map_err(|err| err.to_string())?;
                let existing: Vec<ItemData> = self
                    .items_where(|_| true)?
                    .into_iter()
                    .map(|(_, i)| i)
                    .collect();
                let plan = vault_import::plan(&existing, items);
                let v = self.vault()?;
                for item in &plan.add {
                    let id = v.new_item_id(rng).map_err(e)?;
                    v.put_item(rng, &id, &item.to_bytes()).map_err(e)?;
                }
                self.save()?;
                Ok(Response::Imported {
                    added: plan.add.len(),
                    duplicates: plan.duplicates,
                    conflicts: plan.conflicts,
                    conflict_sites: plan.conflict_sites,
                })
            }
            Request::HealthFilterBegin { size, sums, sig } => {
                // Dropping the old one first removes its temporary file
                // before the new one is made under the same name.
                self.filter_upload = None;
                self.filter_upload = Some(crate::breach::Upload::begin(
                    &self.health_dir(),
                    size,
                    sums,
                    sig,
                )?);
                Ok(Response::Ok)
            }
            Request::HealthFilterChunk { data } => {
                let upload = self.filter_upload.as_mut().ok_or(NO_UPLOAD)?;
                if let Err(m) = upload.push(&data) {
                    self.filter_upload = None;
                    return Err(m);
                }
                Ok(Response::Ok)
            }
            Request::HealthFilterCommit => {
                // Under the daemon lock (about a second of hashing), so no
                // other upload can touch the temporary file meanwhile.
                self.filter_upload.take().ok_or(NO_UPLOAD)?.commit()?;
                Ok(Response::Ok)
            }
            Request::SyncNow => {
                self.vault()?;
                self.sync_shared(true);
                if self.sync.is_none() && !self.shared.open.is_empty() {
                    return Ok(Response::Status(self.status()));
                }
                if self.sync.is_none() {
                    return Err("sync is off; turn it on with `vault sync on PATH`".into());
                }
                self.sync_now(None, true);
                Ok(Response::Status(self.status()))
            }
            Request::GenerateKey {
                title,
                kind,
                confirm,
            } => {
                let key = ssh::generate(kind, &title, confirm)?;
                self.new_key_item(title, key)
            }
            Request::ImportSshKey {
                title,
                private,
                passphrase,
                confirm,
            } => {
                let key =
                    ssh::import(&private, passphrase.as_deref().map(|s| s.as_str()), confirm)?;
                self.new_key_item(title, key)
            }
            Request::PublicKey { id } => match &self.item(&id)?.key {
                Some(KeyData::Ssh { openssh, .. }) => {
                    Ok(Response::PublicKey(ssh::public_line(openssh)?))
                }
                Some(KeyData::OpenPgp { tsk, .. }) => {
                    Ok(Response::PublicKey(pgp::public_armored(tsk)?))
                }
                Some(KeyData::Passkey(_)) => Err("a passkey is only used to sign in".into()),
                None => Err("this item has no key".into()),
            },
            Request::SetKeyConfirm { id, confirm } => {
                let mut item = self.item(&id)?;
                item.key
                    .as_mut()
                    .ok_or("this item has no key")?
                    .set_confirm(confirm);
                item.modified = now();
                self.vault()?
                    .put_item(rng, &id, &item.to_bytes())
                    .map_err(e)?;
                self.save()?;
                Ok(Response::Ok)
            }
            Request::SetItemReauth { id, on } => {
                // The only way to set or clear the mark: a reserved field a
                // `PutItem` cannot touch (item-reauth.md 3.1).
                let mut item = self.item(&id)?;
                if !on {
                    // Switching it off would otherwise be the way round it,
                    // so it takes a check of its own, never an earlier grant.
                    self.reauth_grants.remove(&(who, id));
                    self.ensure_reauth(who, id, &item, "stop asking before showing it")?;
                }
                // Grants from before the change count for nothing after it.
                self.reauth_grants.retain(|(_, item), _| *item != id);
                item.set_reauth(on);
                item.modified = now();
                self.write_item(&id, &item)?;
                Ok(Response::Ok)
            }
            Request::ExportKey { id, method } => {
                self.vault()?;
                // Prove a factor again: an unlocked vault alone is not enough.
                self.prove(&method)?;
                // The proof is a check: grant this client this item
                // (item-reauth.md 2).
                self.grant(who, id);
                match &self.item(&id)?.key {
                    Some(KeyData::Ssh { openssh, .. }) => {
                        Ok(Response::ExportedKey(ssh::private_text(openssh)?))
                    }
                    Some(KeyData::OpenPgp { tsk, .. }) => {
                        Ok(Response::ExportedKey(pgp::secret_armored(tsk)?))
                    }
                    Some(KeyData::Passkey(_)) => Err("passkeys cannot be exported".into()),
                    None => Err("this item has no key".into()),
                }
            }
            Request::GeneratePgpKey {
                title,
                user_id,
                post_quantum,
                confirm,
            } => {
                let key = pgp::generate(&user_id, post_quantum, confirm)?;
                self.new_key_item(title, key)
            }
            Request::ImportPgpKey {
                title,
                key,
                passphrase,
                confirm,
            } => {
                let key = pgp::import(&key, passphrase.as_deref().map(|s| s.as_str()), confirm)?;
                self.new_key_item(title, key)
            }
            Request::PgpSign {
                id,
                data,
                armor,
                text,
            } => {
                let (title, tsk, confirm) = self.pgp_key_checked(who, &id, "sign data")?;
                let sig = pgp::sign(&tsk, &data, armor, text)?;
                self.needs_approval(confirm, &title, "sign data with OpenPGP");
                Ok(Response::Bytes(sig))
            }
            Request::PgpSignMessage {
                id,
                data,
                cleartext,
                armor,
                text,
            } => {
                let (title, tsk, confirm) = self.pgp_key_checked(who, &id, "sign a message")?;
                let msg = pgp::sign_message(&tsk, &data, cleartext, armor, text)?;
                self.needs_approval(confirm, &title, "sign data with OpenPGP");
                Ok(Response::Bytes(msg))
            }
            Request::PgpDecrypt { message } => self.pgp_open(who, &message, pgp::decrypt),
            Request::PgpUnwrap { message } => self.pgp_open(who, &message, pgp::unwrap),
            Request::PgpEncrypt {
                to_items,
                to_certs,
                data,
                armor,
                sign_with,
            } => {
                let mut certs = Vec::new();
                for id in &to_items {
                    certs.push(pgp::certificate(&self.pgp_key(id)?.1)?);
                }
                for c in &to_certs {
                    certs.push(pgp::certificate(c)?);
                }
                let signer = sign_with
                    .map(|id| self.pgp_key_checked(who, &id, "sign an encrypted message"))
                    .transpose()?;
                let out = pgp::encrypt(&certs, &data, armor, signer.as_ref().map(|s| &s.1[..]))?;
                if let Some((title, _, confirm)) = &signer {
                    self.needs_approval(*confirm, title, "sign an encrypted OpenPGP message");
                }
                Ok(Response::Bytes(out))
            }
            Request::PgpVerify {
                data,
                signature,
                certs,
            } => {
                let mut all = Vec::new();
                for (_, tsk, _) in self.pgp_keys()? {
                    all.push(pgp::certificate(&tsk)?);
                }
                for c in &certs {
                    all.push(pgp::certificate(c)?);
                }
                Ok(Response::Verified(pgp::verify(&all, &data, &signature)?))
            }
            Request::Status
            | Request::Init { .. }
            | Request::Pair { .. }
            | Request::PasskeySlots
            | Request::Unlock { .. }
            | Request::SetSync { .. }
            | Request::CloudGet
            | Request::CloudSet { .. }
            | Request::CloudAttach { .. }
            | Request::Lock
            | Request::LockFully
            | Request::Panic { .. }
            | Request::Generate { .. }
            | Request::AppApprovals
            | Request::RevokeAppApproval { .. }
            | Request::ImportAppPasswords
            | Request::GenerateStyled { .. } => {
                unreachable!("handled in dispatch")
            }
            Request::SetQuickUnlock { hours } => {
                self.vault()?;
                self.set_quick_unlock(hours)
            }
        }
    }
}

impl Daemon {
    fn new_key_item(&mut self, title: String, key: KeyData) -> R<Response> {
        if title.trim().is_empty() {
            return Err("give the key a title".into());
        }
        let t = now();
        let mut item = ItemData::default();
        item.title = title;
        item.created = t;
        item.modified = t;
        item.key = Some(key);
        let rng = &mut OsRandom;
        let v = self.vault()?;
        let id = v.new_item_id(rng).map_err(e)?;
        v.put_item(rng, &id, &item.to_bytes()).map_err(e)?;
        self.save()?;
        Ok(Response::ItemSaved { id })
    }
}

/// The activity-log word for a request worth logging, and whether a
/// failure is worth logging too (wrong passwords are; "locked" is not).
fn activity_event(r: &Request) -> Option<(&'static str, bool)> {
    Some(match r {
        Request::Init { .. } => ("init", true),
        Request::Pair { .. } => ("pair", true),
        Request::Unlock { .. } => ("unlock", true),
        Request::Lock | Request::LockFully => ("lock", false),
        Request::Panic { .. } => ("panic-lock", true),
        Request::AddPasswordSlot { .. }
        | Request::AddFido2Slot { .. }
        | Request::AddPasskeySlot { .. }
        | Request::AddTpmSlot { .. }
        | Request::AddRecoverySlot { .. } => ("add-slot", true),
        Request::RecoverySheetBegin { .. } => ("recovery-sheet", true),
        Request::RecoverySheetConfirm => ("remove-slot", true),
        Request::RemoveSlot { .. } => ("remove-slot", true),
        Request::Revoke { .. } => ("revoke", true),
        Request::GetItem { .. } => ("read-item", false),
        Request::GetForFill { .. } => ("autofill", false),
        Request::SetItemReauth { .. } => ("reauth", false),
        Request::ExportKey { .. } => ("export-key", true),
        Request::ExportVault { .. } => ("export-vault", false),
        Request::Import { .. } => ("import", false),
        Request::DeleteItem { .. } => ("delete-item", false),
        Request::PurgeItem { .. } | Request::EmptyTrash => ("purge", false),
        Request::RevokeAppApproval { .. } => ("revoke-app", false),
        _ => return None,
    })
}

/// The item a request names, for the synced activity log.
fn activity_item(r: &Request) -> Option<ItemId> {
    match r {
        Request::GetItem { id }
        | Request::GetForFill { id, .. }
        | Request::SetItemReauth { id, .. }
        | Request::ExportKey { id, .. }
        | Request::DeleteItem { id } => Some(*id),
        _ => None,
    }
}

/// An item as clients see it: private keys stay in the daemon.
fn without_key(mut item: ItemData) -> ItemData {
    item.key = None;
    // The trash mark and earlier passwords are the vault's own; clients get
    // the history through `PasswordHistory`.
    item.fields.retain(|f| !ItemData::is_reserved_field(f));
    item
}

/// The item's SSH or OpenPGP key.
fn ssh_or_pgp(item: &ItemData) -> Option<&KeyData> {
    item.key
        .as_ref()
        .filter(|k| !matches!(k, KeyData::Passkey(_)))
}

fn describe_key(k: &KeyData) -> String {
    match k {
        KeyData::Ssh { openssh, .. } => {
            ssh::describe(openssh).unwrap_or_else(|_| "unreadable SSH key".into())
        }
        KeyData::OpenPgp { tsk, .. } => {
            pgp::describe_with_note(tsk).unwrap_or_else(|_| "unreadable OpenPGP key".into())
        }
        KeyData::Passkey(p) => format!("passkey for {}", p.rp_id),
    }
}

fn totp(item: &ItemData) -> R<Response> {
    let cfg = item.totp.as_ref().ok_or("this item has no TOTP seed")?;
    let t = now();
    Ok(Response::Totp {
        code: Zeroizing::new(cfg.code_at(t).map_err(e)?),
        remaining: cfg.remaining(t),
    })
}

/// Why a flagged page gets no login, for the extension to show.
fn refusal(w: &PageWarning) -> String {
    match w {
        PageWarning::Lookalike { saved, .. } => {
            format!("not filled: this site only looks like {saved}, where your login is saved")
        }
        PageWarning::MixedScript => {
            "not filled: this address mixes alphabets, a trick lookalike sites use".into()
        }
        PageWarning::IpAddress => {
            "not filled: this page is a bare IP address and no login is saved for it".into()
        }
        PageWarning::NotHttps => {
            "not filled: this page is not https and no login is saved for it".into()
        }
    }
}

/// Cards and identities are not bound to sites, so they are filled only into
/// `https` pages (and the extension fills only the top frame).
/// An `https` page, or a `localhost` one (for testing on this computer).
fn https_page(origin: &str, refusal: &str) -> R<()> {
    let local = origin
        .strip_prefix("http://localhost")
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(':'));
    if local || (origin.starts_with("https://") && origin.len() > "https://".len()) {
        Ok(())
    } else {
        Err(refusal.into())
    }
}

fn form_origin(origin: &str) -> R<()> {
    if origin.starts_with("https://") && origin.len() > "https://".len() {
        Ok(())
    } else {
        Err("cards and addresses are filled only on https pages".into())
    }
}

fn fits(f: &Factor, m: &UnlockMethod) -> bool {
    matches!(
        (f, m),
        (Factor::PasswordOnly, UnlockMethod::Password { .. })
            | (Factor::PasswordFido2 { .. }, UnlockMethod::Fido2 { .. })
            | (Factor::PasswordTpm { .. }, UnlockMethod::Tpm { .. })
            | (Factor::Recovery, UnlockMethod::Recovery { .. })
    ) || matches!(
        (f, m),
        (
            Factor::PasswordFido2 { credential_id: c, require_uv: true, .. },
            UnlockMethod::Passkey { credential_id, .. },
        ) if c == credential_id
    )
}

/// A PRF output from a client as a hardware key.
fn prf_key(out: &[u8]) -> R<HwKey> {
    let b: [u8; 32] = out
        .try_into()
        .map_err(|_| "a passkey PRF output is 32 bytes")?;
    Ok(HwKey::new(b))
}

/// The check for a password that will be the only thing guarding a new slot
/// (a first password, or an extra password-only slot). Slots that also need a
/// security key or the TPM can keep the plain length rule, because the
/// hardware factor carries the strength there.
fn check_new_password(p: &str) -> R<()> {
    check_password(p)?;
    let est = zxcvbn::zxcvbn(p, &[]);
    if est.score() >= zxcvbn::Score::Three {
        return Ok(());
    }
    let tip = est
        .feedback()
        .and_then(|f| f.warning())
        .map_or_else(String::new, |w| format!(" ({w})"));
    Err(format!(
        "that password is too easy to guess{tip}; use a longer one, or a few unrelated words"
    ))
}

pub(crate) use vault_core::health::judged;

fn is_system_record(data: &[u8]) -> bool {
    data.first() == Some(&vault_core::item::SYSTEM_RECORD_SCHEMA)
}

fn check_password(p: &str) -> R<()> {
    if p.chars().count() < 8 {
        Err("the password must be at least 8 characters".into())
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod judged_tests {
    #[test]
    fn only_the_start_of_a_long_password_is_judged() {
        assert_eq!(super::judged("short"), "short");
        assert_eq!(super::judged(&"é".repeat(100)).chars().count(), 32);
    }
}

#[cfg(test)]
mod system_record_tests {
    #[test]
    fn only_system_records_stay_behind() {
        let schema = vault_core::item::SYSTEM_RECORD_SCHEMA;
        assert!(super::is_system_record(&[schema, 1, 2]));
        assert!(!super::is_system_record(&[schema - 1, 1, 2]));
        assert!(!super::is_system_record(&[]));
    }
}
