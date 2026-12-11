//! Panic lock, receive and local side (docs/design/panic-lock.md 3.4, 5.1,
//! 5.2): the verifier state kept in `vaultd`'s private state folder, and
//! the folder-sync transport (`<synced file>.signals/`).
//!
//! Verifier state is not secret but decides what is obeyed, so it lives
//! only in the state folder, which other programs cannot write.

use std::collections::HashMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use vault_core::SecureRandom;
use vault_core::device::StandbyPublic;
use vault_core::signal::{self, Kind, Panic, Series};

/// State file: the standby keys of this vault's devices.
pub const STANDBY_KEYS: &str = "standby-keys";
/// State file: the highest counter seen (or sent) for each series.
pub const SIGNAL_SEEN: &str = "signal-seen";
/// Largest signal file read (3.2: at most 8 KiB).
pub const MAX_FILE: u64 = 8 * 1024;
/// Signal files looked at per scan.
pub const MAX_FILES_PER_SCAN: usize = 256;
/// How often the folder is scanned, locked or not.
pub const SCAN_EVERY: Duration = Duration::from_secs(5);
/// At most one panic acted on per issuer in this time (5.3).
pub const PER_ISSUER: Duration = Duration::from_secs(10);

/// One device's standby key as this device last saw it in the registry.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Known {
    pub device_id: u64,
    pub key_epoch: u32,
    pub standby: Vec<u8>,
    /// The key before the last change, so a signal signed just before the
    /// rotation still counts. Kept for [`PREVIOUS_FOR`] after the change.
    pub previous: Option<(u32, Vec<u8>)>,
    /// When `previous` stops counting (Unix seconds).
    pub previous_until: u64,
}

/// How long a replaced standby key still counts.
pub const PREVIOUS_FOR: u64 = 7 * 86_400;

/// The `standby-keys` state file.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct StandbyKeys {
    pub vault_id: [u8; 16],
    pub keys: Vec<Known>,
    /// When this device started to follow this vault's signals: older
    /// signals are not obeyed (a new device must not act on months-old
    /// panics still in the folder).
    pub since: u64,
}

impl StandbyKeys {
    pub fn decode(b: &[u8]) -> Option<StandbyKeys> {
        postcard::from_bytes(b).ok()
    }

    pub fn encode(&self) -> Vec<u8> {
        postcard::to_allocvec(self).unwrap_or_default()
    }

    /// Merge freshly read registry keys: a device whose key changed keeps
    /// its last key as `previous`; a lower epoch than already seen is
    /// ignored; devices no longer listed are dropped.
    pub fn refresh(
        &self,
        vault_id: [u8; 16],
        now: Vec<(u64, u32, Vec<u8>)>,
        time: u64,
    ) -> StandbyKeys {
        let same_vault = self.vault_id == vault_id && self.since != 0;
        let keys = now
            .into_iter()
            .map(|(device_id, key_epoch, standby)| {
                let old = self
                    .keys
                    .iter()
                    .find(|k| k.device_id == device_id && same_vault);
                // A record put back from an older epoch (by someone with the
                // vault key) never replaces a newer key.
                if let Some(o) = old
                    && o.key_epoch > key_epoch
                {
                    return o.clone();
                }
                let (previous, previous_until) = match old {
                    Some(o) if o.standby != standby => {
                        (Some((o.key_epoch, o.standby.clone())), time + PREVIOUS_FOR)
                    }
                    Some(o) => (o.previous.clone(), o.previous_until),
                    None => (None, 0),
                };
                Known {
                    device_id,
                    key_epoch,
                    standby,
                    previous,
                    previous_until,
                }
            })
            .collect();
        StandbyKeys {
            vault_id,
            keys,
            since: if same_vault { self.since } else { time },
        }
    }

    /// The standby key `issuer` had at `key_epoch`, if known.
    pub fn key_for(&self, issuer: u64, key_epoch: u32, time: u64) -> Option<StandbyPublic> {
        let k = self.keys.iter().find(|k| k.device_id == issuer)?;
        let bytes = if k.key_epoch == key_epoch {
            &k.standby
        } else {
            match &k.previous {
                Some((e, b)) if *e == key_epoch && time < k.previous_until => b,
                _ => return None,
            }
        };
        StandbyPublic::from_bytes(bytes).ok()
    }
}

/// The `signal-seen` state file.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Seen(pub Vec<((u64, u8, u32, u8), u64)>);

fn key(s: Series) -> (u64, u8, u32, u8) {
    (s.0, s.1 as u8, s.2, s.3 as u8)
}

impl Seen {
    /// `None` when the file is damaged: callers must not start counting
    /// afresh (old signals would count again, and an issuer's new ones
    /// would look like replays).
    pub fn decode(b: &[u8]) -> Option<Seen> {
        postcard::from_bytes(b).ok()
    }

    pub fn encode(&self) -> Vec<u8> {
        postcard::to_allocvec(self).unwrap_or_default()
    }

    pub fn last(&self, s: Series) -> Option<u64> {
        let k = key(s);
        self.0.iter().find(|(x, _)| *x == k).map(|(_, c)| *c)
    }

    pub fn set(&mut self, s: Series, counter: u64) {
        let k = key(s);
        match self.0.iter_mut().find(|(x, _)| *x == k) {
            Some(e) => e.1 = counter,
            None => self.0.push((k, counter)),
        }
    }
}

/// The folder next to a synced vault file where signals are exchanged.
pub fn folder(synced: &Path) -> PathBuf {
    let mut s = OsString::from(synced.as_os_str());
    s.push(".signals");
    PathBuf::from(s)
}

/// The file name a signal is written under (3.2).
pub fn file_name(s: &signal::Signal) -> String {
    format!(
        "{:016x}-{}-{}-{}.sig",
        s.issuer, s.kind as u8, s.key_epoch, s.counter
    )
}

/// What became of one signal file.
#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// Valid, new and for this device: lock.
    Lock { issuer: u64, issued_at: u64 },
    /// Valid and new, but not for this device (or rate limited).
    Ignored,
    /// Refused for good (bad signature, replay, other vault, malformed).
    Refused(&'static str),
    /// Not decidable now (unknown issuer, or a kind handled while unlocked):
    /// looked at again later.
    Later,
}

/// A file as last looked at: a file that changes is looked at again.
pub type Stamp = (u64, Option<std::time::SystemTime>);

/// In-memory receive state.
#[derive(Default)]
pub struct Receiver {
    /// Files already looked at, with their size and time then. Damaged or
    /// forged files are looked at again when they change, so a junk file
    /// cannot take the name a real signal will be written under.
    pub looked: HashMap<OsString, Stamp>,
    pub last_scan: Option<Instant>,
    pub last_acted: HashMap<u64, Instant>,
}

/// Directory entries read per scan, and the most files remembered.
pub const MAX_ENTRIES: usize = 4096;

/// Read a signal file without following links or blocking on a FIFO, and
/// at most [`MAX_FILE`] bytes. `None` for anything but a small regular file.
pub fn read_signal(path: &Path) -> Option<(Vec<u8>, Stamp)> {
    use std::io::Read;
    let mut o = std::fs::OpenOptions::new();
    o.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.custom_flags(nix::libc::O_NOFOLLOW | nix::libc::O_NONBLOCK);
    }
    let f = o.open(path).ok()?;
    let m = f.metadata().ok()?;
    if !m.is_file() || m.len() > MAX_FILE {
        return None;
    }
    let mut bytes = Vec::new();
    f.take(MAX_FILE + 1).read_to_end(&mut bytes).ok()?;
    if bytes.len() as u64 > MAX_FILE {
        return None;
    }
    Some((bytes, (m.len(), m.modified().ok())))
}

/// Write a signal into the shared folder: a fresh temporary file that must
/// not exist yet (so a planted link is never followed), then a rename.
pub fn write_signal(dir: &Path, name: &str, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    std::fs::create_dir_all(dir)?;
    let mut nonce = [0u8; 8];
    vault_core::OsRandom
        .fill(&mut nonce)
        .map_err(|_| std::io::Error::other("no randomness"))?;
    let tmp = dir.join(format!(".{name}.{:016x}.tmp", u64::from_le_bytes(nonce)));
    let mut o = std::fs::OpenOptions::new();
    o.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o644);
    }
    let mut f = o.open(&tmp)?;
    let r = f.write_all(bytes).and_then(|()| f.sync_all());
    drop(f);
    let r = r.and_then(|()| std::fs::rename(&tmp, dir.join(name)));
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

/// Decide one signal (5.2). `seen` is updated before the caller acts.
pub fn judge(
    bytes: &[u8],
    me: u64,
    keys: &StandbyKeys,
    seen: &mut Seen,
    last_acted: &mut HashMap<u64, Instant>,
    time: u64,
) -> Outcome {
    let Ok(u) = signal::parse(bytes) else {
        return Outcome::Refused("malformed");
    };
    if u.signal.vault_id != keys.vault_id {
        return Outcome::Refused("another vault");
    }
    if u.signal.kind != Kind::Panic {
        return Outcome::Later;
    }
    if u.signal.issuer == me {
        // Its own signals: it locked before sending.
        return Outcome::Ignored;
    }
    // Issued before this device followed the vault (five minutes allowed
    // for clocks): not obeyed.
    if u.signal.issued_at.saturating_add(300) < keys.since {
        return Outcome::Ignored;
    }
    let Some(pk) = keys.key_for(u.signal.issuer, u.signal.key_epoch, time) else {
        return Outcome::Later;
    };
    let Ok(s) = u.verify_standby(&pk) else {
        return Outcome::Refused("bad signature");
    };
    let series = s.series();
    if !signal::counter_ok(seen.last(series), s.counter) {
        return Outcome::Refused("replayed or out of range");
    }
    seen.set(series, s.counter);
    let Ok(p) = Panic::decode(&s.body) else {
        return Outcome::Refused("malformed panic");
    };
    if !p.applies_to(s.issuer, me) {
        return Outcome::Ignored;
    }
    if last_acted
        .get(&s.issuer)
        .is_some_and(|t| t.elapsed() < PER_ISSUER)
    {
        return Outcome::Ignored;
    }
    last_acted.insert(s.issuer, Instant::now());
    Outcome::Lock {
        issuer: s.issuer,
        issued_at: s.issued_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_core::OsRandom;
    use vault_core::device::StandbyKey;
    use vault_core::signal::{Scope, Signal};

    fn panic_sig(k: &StandbyKey, issuer: u64, counter: u64, scope: Scope) -> Vec<u8> {
        Signal {
            vault_id: [7; 16],
            issuer,
            counter,
            issued_at: 1_700_000_100,
            kind: Kind::Panic,
            key_epoch: 0,
            body: Panic {
                scope,
                full_unlock_next: true,
                clear_clipboard: false,
                stop_client_caches: false,
            }
            .encode()
            .unwrap(),
        }
        .sign_standby(k)
        .unwrap()
    }

    #[test]
    fn judge_follows_the_receive_rules() {
        let k = StandbyKey::generate(&mut OsRandom).unwrap();
        let other = StandbyKey::generate(&mut OsRandom).unwrap();
        let keys = StandbyKeys::default().refresh(
            [7; 16],
            vec![(5, 0, k.public().to_bytes())],
            1_700_000_000,
        );
        let mut seen = Seen::default();
        let mut acted = HashMap::new();
        let me = 9;
        let mut j =
            |b: &[u8], seen: &mut Seen| judge(b, me, &keys, seen, &mut acted, 1_700_000_200);
        // Unknown issuer: later. Other vault, junk: refused.
        assert_eq!(
            j(&panic_sig(&k, 6, 1, Scope::All), &mut seen),
            Outcome::Later
        );
        assert_eq!(j(b"junk", &mut seen), Outcome::Refused("malformed"));
        let mut wrong_vault = panic_sig(&k, 5, 1, Scope::All);
        wrong_vault[8] ^= 1;
        assert_eq!(
            j(&wrong_vault, &mut seen),
            Outcome::Refused("another vault")
        );
        // Signed by another key: refused, and the counter is not used up.
        assert_eq!(
            j(&panic_sig(&other, 5, 1, Scope::All), &mut seen),
            Outcome::Refused("bad signature")
        );
        assert_eq!(
            seen.last((5, signal::KeyUsed::Standby, 0, Kind::Panic)),
            None
        );
        // Valid: lock; replay refused; a jump over 1,024 refused.
        let ok = panic_sig(&k, 5, 1, Scope::All);
        assert!(matches!(j(&ok, &mut seen), Outcome::Lock { issuer: 5, .. }));
        assert_eq!(
            j(&ok, &mut seen),
            Outcome::Refused("replayed or out of range")
        );
        assert_eq!(
            j(&panic_sig(&k, 5, 2000, Scope::All), &mut seen),
            Outcome::Refused("replayed or out of range")
        );
        // Within ten seconds: counted but not acted on again.
        assert_eq!(
            j(&panic_sig(&k, 5, 2, Scope::All), &mut seen),
            Outcome::Ignored
        );
        assert_eq!(
            seen.last((5, signal::KeyUsed::Standby, 0, Kind::Panic)),
            Some(2)
        );
        // Issued before this device followed the vault.
        let old = Signal {
            issued_at: 1_699_999_000,
            ..parse_ok(&panic_sig(&k, 5, 4, Scope::All))
        }
        .sign_standby(&k)
        .unwrap();
        assert_eq!(j(&old, &mut seen), Outcome::Ignored);
        // Not in scope.
        assert_eq!(
            j(&panic_sig(&k, 5, 3, Scope::Listed(vec![1, 2])), &mut seen),
            Outcome::Ignored
        );
    }

    fn parse_ok(b: &[u8]) -> Signal {
        signal::parse(b).unwrap().signal
    }

    #[test]
    fn signal_files_are_read_safely() {
        let d = tempfile::tempdir().unwrap();
        write_signal(d.path(), "a.sig", b"hello").unwrap();
        assert_eq!(read_signal(&d.path().join("a.sig")).unwrap().0, b"hello");
        std::fs::write(d.path().join("big.sig"), vec![0; MAX_FILE as usize + 1]).unwrap();
        assert!(read_signal(&d.path().join("big.sig")).is_none());
        std::fs::create_dir(d.path().join("dir.sig")).unwrap();
        assert!(read_signal(&d.path().join("dir.sig")).is_none());
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(d.path().join("a.sig"), d.path().join("link.sig")).unwrap();
            assert!(read_signal(&d.path().join("link.sig")).is_none());
        }
        // Nothing but the signal is left behind.
        let names: Vec<_> = std::fs::read_dir(d.path())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .filter(|n| n.to_string_lossy().ends_with(".tmp"))
            .collect();
        assert!(names.is_empty());
    }

    #[test]
    fn a_damaged_seen_file_is_not_taken_as_empty() {
        assert!(Seen::decode(&[0xff; 3]).is_none());
        assert_eq!(
            Seen::decode(&Seen::default().encode()),
            Some(Seen::default())
        );
    }

    #[test]
    fn a_rotated_key_is_kept_as_previous() {
        let a = StandbyKey::generate(&mut OsRandom).unwrap();
        let b = StandbyKey::generate(&mut OsRandom).unwrap();
        let t = 1_000;
        let s1 = StandbyKeys::default().refresh([1; 16], vec![(5, 0, a.public().to_bytes())], t);
        assert_eq!(s1.since, t);
        let s2 = s1.refresh([1; 16], vec![(5, 1, b.public().to_bytes())], t + 5);
        assert_eq!(s2.since, t);
        assert!(s2.key_for(5, 1, t + 6).is_some());
        assert!(s2.key_for(5, 0, t + 6).is_some());
        // The replaced key stops counting after a week.
        assert!(s2.key_for(5, 0, t + 5 + PREVIOUS_FOR).is_none());
        assert!(s2.key_for(5, 2, t + 6).is_none());
        let s3 = s2.refresh([1; 16], vec![(5, 1, b.public().to_bytes())], t + 9);
        assert_eq!(s3, s2);
        // An older record put back does not replace the newer key.
        let rolled = s2.refresh([1; 16], vec![(5, 0, a.public().to_bytes())], t + 9);
        assert_eq!(rolled, s2);
        // A different vault starts over.
        let s4 = s2.refresh([2; 16], vec![(5, 1, b.public().to_bytes())], t + 9);
        assert!(s4.key_for(5, 0, t + 9).is_none());
        assert_eq!(s4.since, t + 9);
        assert_eq!(StandbyKeys::decode(&s2.encode()), Some(s2));
        assert_eq!(
            folder(Path::new("/x/v.svault")),
            Path::new("/x/v.svault.signals")
        );
    }
}
