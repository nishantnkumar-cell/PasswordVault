//! The tamper-evident activity log, daemon side (docs/design/activity-log.md
//! 3.2, 3.3, 3.4, 5): this device's chain and open segment, written into
//! the vault as a system record with the vault's next write, at lock, or
//! after 6 hours; the records of every device found in the vault; and which
//! of them to prune.
//!
//! The daemon's use of it (the mirror and pending files, unlock, the
//! viewer) is in `daemon/activity.rs`.

use std::collections::BTreeMap;

use vault_core::actlog::{
    Chain, DEVICE_BUDGET, LogEntry, LogSegment, LogSettings, MAX_ENTRIES, SEAL_AFTER, TOTAL_BUDGET,
    event, segment_id,
};
use vault_core::device::{DeviceKey, DevicePublic};
use vault_core::{ItemId, SecureRandom, Vault};

/// This device's newest entry, kept in the state directory (3.3) and
/// updated at every append: `segment_no`, next `seq`, head hash.
#[derive(serde::Serialize, serde::Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogHead {
    pub segment_no: u64,
    pub next_seq: u64,
    pub head: [u8; 32],
}

/// Name of the checkpoint file in the state directory.
pub const HEAD_FILE: &str = "log-head";
/// The encrypted entries not yet in a written vault (3.4).
pub const MIRROR_FILE: &str = "log-mirror";
/// The signed notes made while locked (3.4).
pub const PENDING_FILE: &str = "log-pending";
/// An open segment with entries not yet in a written vault file is written
/// after this long, even without another write (3.2).
pub const WRITE_AFTER: u64 = 6 * 3600;
/// Log records read from a vault at most. Each is a decoded system record
/// filed under its own segment id; past this the rest are not looked at.
pub const MAX_RECORDS: usize = 16_384;
/// Segment signatures checked at most per pass (unlock, viewer). Segments
/// past this count as unverified: they are not shown and never pruned.
pub const MAX_VERIFY: usize = 4096;

pub struct LogState {
    chain: Chain,
    /// The key's fingerprint, named in every segment.
    fp: [u8; 32],
    segment_no: u64,
    /// The first segment number no filed record or checkpoint has used.
    floor: u64,
    /// Entries of the open segment.
    entries: Vec<LogEntry>,
    /// When the open segment's first entry was made.
    started: u64,
    /// The open segment changed since it was last put into the vault.
    dirty: bool,
    /// When the oldest entry not yet in a written vault file was made.
    unwritten_since: Option<u64>,
    /// Mirror records appended since the last write.
    pub mirrored: usize,
    /// The synced privacy settings, read at unlock.
    pub settings: LogSettings,
    /// When the 6-hour write was last tried.
    pub last_write_try: Option<u64>,
}

/// The activity-log word (`vault activity`) for an event code.
pub fn event_name(code: u16) -> &'static str {
    match code {
        event::UNLOCK => "unlock",
        event::UNLOCK_FAILED => "unlock failed",
        event::LOCK => "lock",
        event::ITEM_OPENED => "item opened",
        event::FILL => "fill",
        event::TOTP => "totp",
        event::KEY_USE => "key use",
        event::EXPORT => "export",
        event::RECOVERY_MADE => "recovery made",
        event::SLOT_CHANGED => "unlock method changed",
        event::DEVICE => "device",
        event::SHARE => "share",
        event::TRAVEL => "travel mode",
        event::PANIC => "panic",
        event::SETTINGS => "settings",
        event::LOG_CLEARED => "log cleared",
        _ => "unknown",
    }
}

/// A few words on an entry's `extra`, for the viewer.
pub fn detail(e: &LogEntry) -> String {
    use vault_core::actlog::{LOCKED_MARK, cleared, factor, lock_reason, recorded_while_locked};
    let factor_name = |b: Option<&u8>| match b.copied() {
        Some(factor::PASSWORD) => "password",
        Some(factor::FIDO2) => "security key",
        Some(factor::TPM) => "TPM",
        Some(factor::PASSKEY) => "phone passkey",
        Some(factor::RECOVERY) => "recovery code",
        Some(factor::QUICK) => "quick unlock",
        _ => "",
    };
    let count = |b: &[u8]| {
        b.get(1..9)
            .and_then(|c| <[u8; 8]>::try_from(c).ok())
            .map_or(0, u64::from_le_bytes)
    };
    match e.event {
        event::UNLOCK | event::UNLOCK_FAILED => {
            let locked = recorded_while_locked(e);
            let rest = if locked {
                &e.extra[LOCKED_MARK.len()..]
            } else {
                &e.extra[..]
            };
            let f = factor_name(rest.first());
            match (locked, f.is_empty()) {
                (true, true) => "recorded while locked".into(),
                (true, false) => format!("{f}, recorded while locked"),
                (false, _) => f.into(),
            }
        }
        event::LOCK => match e.extra.first().copied() {
            Some(lock_reason::IDLE) => "idle".into(),
            Some(lock_reason::SUSPEND) => "suspend or screen lock".into(),
            Some(lock_reason::PANIC) => "panic".into(),
            Some(lock_reason::MANUAL) => "by hand".into(),
            Some(lock_reason::STOPPED) => "vaultd stopped".into(),
            _ => String::new(),
        },
        event::SETTINGS
            if e.extra.len() == 14
                && e.extra[..8]
                    == vault_core::actlog::setting_hash(vault_core::actlog::SETTINGS_NAME) =>
        {
            let one = |b: &[u8]| {
                format!(
                    "{}, {} days",
                    if b[0] == 1 {
                        "full detail"
                    } else {
                        "unlocks only"
                    },
                    u16::from_le_bytes([b[1], b[2]])
                )
            };
            format!("{} -> {}", one(&e.extra[8..11]), one(&e.extra[11..14]))
        }
        event::LOG_CLEARED if e.extra.len() == 16 => {
            let was = u64::from_le_bytes(e.extra[..8].try_into().unwrap_or_default());
            let now = u64::from_le_bytes(e.extra[8..].try_into().unwrap_or_default());
            format!("own log rolled back from {was} to {now}")
        }
        event::LOG_CLEARED if e.extra.len() == 9 => match e.extra[0] {
            cleared::PENDING_DROPPED => format!(
                "{} notes made while locked were dropped (over 1,000)",
                count(&e.extra)
            ),
            cleared::PENDING_REFUSED => format!(
                "{} notes made while locked were refused (bad signature)",
                count(&e.extra)
            ),
            cleared::MIRROR_LOST => {
                format!("{} unsaved entries could not be recovered", count(&e.extra))
            }
            cleared::HEAD_RESTORED => format!("log head restored from sync at {}", count(&e.extra)),
            cleared::MIRROR_UNREADABLE => format!(
                "the unsaved-entries file was not readable ({} bytes, set aside)",
                count(&e.extra)
            ),
            _ => String::new(),
        },
        _ => String::new(),
    }
}

/// The event code for a word of the local `activity.log`, if it belongs in
/// the synced log (3.5).
pub fn code_for(word: &str) -> Option<u16> {
    Some(match word {
        "unlock" => event::UNLOCK,
        "lock" => event::LOCK,
        "read-item" => event::ITEM_OPENED,
        "autofill" => event::FILL,
        "ssh-sign" => event::KEY_USE,
        "export-key" | "export-vault" => event::EXPORT,
        "add-slot" | "remove-slot" | "revoke" => event::SLOT_CHANGED,
        "recovery-sheet" => event::RECOVERY_MADE,
        _ => return None,
    })
}

/// One log record found in the vault.
#[derive(Clone)]
pub struct Found {
    pub id: ItemId,
    pub seg: LogSegment,
    /// Size of the record's bytes.
    pub bytes: usize,
}

/// Every log segment in the vault, by device, each sorted by segment
/// number. Only records filed under their own segment id count (anything
/// else cannot have been written by the device it names), and at most
/// [`MAX_RECORDS`] are read. Signatures are not checked here.
pub fn find_segments(v: &Vault) -> BTreeMap<u64, Vec<Found>> {
    let vault_id = v.vault_id();
    let mut out: BTreeMap<u64, Vec<Found>> = BTreeMap::new();
    let mut n = 0;
    let ids: Vec<ItemId> = v.item_ids().copied().collect();
    for id in ids {
        if n >= MAX_RECORDS {
            break;
        }
        let Ok(b) = v.get_item(&id) else { continue };
        if !vault_core::item::is_system_record(&b) {
            continue;
        }
        let Ok(seg) = LogSegment::from_record(&b) else {
            continue;
        };
        if segment_id(&vault_id, seg.device_id, seg.segment_no) != id {
            continue;
        }
        n += 1;
        out.entry(seg.device_id).or_default().push(Found {
            id,
            bytes: b.len(),
            seg,
        });
    }
    for segs in out.values_mut() {
        segs.sort_by_key(|f| f.seg.segment_no);
    }
    out
}

/// What pruning needs to know about one segment.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SegInfo {
    pub id: ItemId,
    pub device: u64,
    pub no: u64,
    pub bytes: usize,
    /// Time of its newest entry.
    pub newest: u64,
    /// Its signature checked out against a key the registry (or this
    /// device) holds for that device.
    pub verified: bool,
}

/// Which segments to delete (5 "Prune", and the budgets under it). Per
/// device, sorted by number, from the oldest: delete verified segments
/// whose newest entry is older than `keep_secs`, or while the device's
/// total is over [`DEVICE_BUDGET`]; then, while all devices together are
/// over [`TOTAL_BUDGET`], the oldest deletable segment of the device with
/// the most verified log data. A segment that does not verify is never
/// deleted (it is evidence that cannot be checked) but is stepped over, so
/// it cannot hold the budgets off for ever; a device's newest *verified*
/// segment is never deleted (it anchors the chain). Records someone forged
/// thus cannot steer pruning onto real ones, only take up room.
pub fn plan_prune(segs: &[SegInfo], keep_secs: u64, now: u64) -> Vec<ItemId> {
    let mut by_dev: BTreeMap<u64, Vec<&SegInfo>> = BTreeMap::new();
    for s in segs {
        by_dev.entry(s.device).or_default().push(s);
    }
    // Per device: the verified segments that may go, oldest first (all
    // but the newest verified one).
    let mut cands: BTreeMap<u64, std::collections::VecDeque<&SegInfo>> = BTreeMap::new();
    let mut verified_bytes: BTreeMap<u64, usize> = BTreeMap::new();
    for (dev, list) in by_dev.iter_mut() {
        list.sort_by_key(|s| s.no);
        let newest = list.iter().rposition(|s| s.verified);
        let c: std::collections::VecDeque<&SegInfo> = list
            .iter()
            .enumerate()
            .filter(|(i, s)| s.verified && Some(*i) != newest && newest.is_some_and(|n| *i < n))
            .map(|(_, s)| *s)
            .collect();
        verified_bytes.insert(
            *dev,
            list.iter().filter(|s| s.verified).map(|s| s.bytes).sum(),
        );
        cands.insert(*dev, c);
    }
    let mut out = Vec::new();
    let mut total: usize = segs.iter().map(|s| s.bytes).sum();
    for (dev, list) in &by_dev {
        let mut dev_total: usize = list.iter().map(|s| s.bytes).sum();
        let c = cands.get_mut(dev).expect("every device has an entry");
        while let Some(s) = c.front().copied() {
            let old = s.newest.saturating_add(keep_secs) < now;
            if !old && dev_total <= DEVICE_BUDGET {
                break;
            }
            c.pop_front();
            out.push(s.id);
            dev_total -= s.bytes;
            total -= s.bytes;
            *verified_bytes.get_mut(dev).expect("set above") -= s.bytes;
        }
    }
    while total > TOTAL_BUDGET {
        let pick = cands
            .iter()
            .filter(|(_, c)| !c.is_empty())
            .max_by_key(|(dev, _)| verified_bytes[*dev])
            .map(|(dev, _)| *dev);
        let Some(dev) = pick else { break };
        let Some(s) = cands.get_mut(&dev).and_then(|c| c.pop_front()) else {
            break;
        };
        out.push(s.id);
        total -= s.bytes;
        *verified_bytes.get_mut(&dev).expect("set above") -= s.bytes;
    }
    out
}

impl LogState {
    /// Take up this device's chain (3.3, 5, 9). From its newest segment in
    /// the vault that verifies with this device's key: the newest one
    /// carries on if it is still open, is the highest-numbered record filed
    /// under this device, and the checkpoint is not past it. Never reuses a
    /// segment id or a seq: a new segment is numbered above every record
    /// filed under this device and the checkpoint's segment; and when no
    /// filed record verifies (the device key changed, or they were forged)
    /// the chain carries on after the checkpoint or the highest seq any
    /// filed record claims, rather than at genesis. `own` is this device's
    /// segments from [`find_segments`]. A checkpoint ahead of the vault (a
    /// rollback) is dealt with by [`LogState::catch_up`], after the mirror.
    pub fn open(
        v: &Vault,
        device_id: u64,
        key: &DeviceKey,
        own: &[Found],
        head: Option<LogHead>,
        settings: LogSettings,
        now: u64,
    ) -> LogState {
        let vault_id = v.vault_id();
        let public = key.public();
        let fp = public.fingerprint();
        let newest = own
            .iter()
            .rev()
            .take(MAX_VERIFY)
            .find(|f| f.seg.verify(&vault_id, &public).is_ok())
            .map(|f| f.seg.clone());
        // Records that do not verify (an earlier key's, or forged) count for
        // numbering only near what this device knows it wrote: one filed at
        // a huge number cannot push this device to the end of the number
        // space, where it could no longer seal segments.
        let known = newest
            .as_ref()
            .map(|s| s.segment_no)
            .into_iter()
            .chain(head.map(|h| h.segment_no))
            .max()
            .unwrap_or(0);
        let plausible = |f: &&Found| f.seg.segment_no <= known.saturating_add(MAX_JUMP);
        let max_filed = own.iter().filter(plausible).map(|f| f.seg.segment_no).max();
        // The first segment number nothing has used.
        let floor = max_filed
            .into_iter()
            .chain(head.map(|h| h.segment_no))
            .max()
            .map_or(0, |n| n.saturating_add(1));
        let mut st = LogState {
            chain: Chain::start(vault_id, device_id, &fp),
            fp,
            segment_no: floor,
            floor,
            entries: Vec::new(),
            started: now,
            dirty: false,
            unwritten_since: None,
            mirrored: 0,
            settings,
            last_write_try: None,
        };
        if let Some(s) = newest {
            let Some(next) = s.first_seq.checked_add(s.entries.len() as u64) else {
                return st;
            };
            st.chain.next_seq = next;
            st.chain.head = s.head;
            let age = now.saturating_sub(s.entries[0].time);
            if s.entries.len() < MAX_ENTRIES
                && age < SEAL_AFTER
                && s.device_fp == fp
                && max_filed == Some(s.segment_no)
                && head.is_none_or(|h| h.segment_no <= s.segment_no)
            {
                st.segment_no = s.segment_no;
                st.started = s.entries[0].time;
                st.entries = s.entries;
            }
        } else if !own.is_empty() {
            let base = head.map_or(0, |h| h.next_seq);
            let claimed = own
                .iter()
                .filter(plausible)
                .filter_map(|f| f.seg.first_seq.checked_add(f.seg.entries.len() as u64))
                .filter(|n| *n <= base.saturating_add(MAX_SEQ_JUMP))
                .max()
                .unwrap_or(0);
            match head {
                Some(h) if h.next_seq >= claimed => {
                    st.chain.next_seq = h.next_seq;
                    st.chain.head = h.head;
                }
                // The genesis of this key stays as `prev`: the viewer shows
                // "history starts here" for this key's first segment.
                _ => st.chain.next_seq = claimed,
            }
        }
        st
    }

    /// The rollback check (5): if the checkpoint says this device made more
    /// entries than the vault (and the mirror) hold, close the open segment
    /// and carry on from the checkpoint's seq and head in a new segment,
    /// so no seq and no segment id is used twice; the lost entries show as
    /// a gap. Returns `(was, now)`: the checkpoint's next seq and the one
    /// the vault had.
    pub fn catch_up(
        &mut self,
        v: &mut Vault,
        rng: &mut dyn SecureRandom,
        key: &DeviceKey,
        head: &LogHead,
    ) -> Option<(u64, u64)> {
        if head.next_seq <= self.chain.next_seq {
            return None;
        }
        let had = self.chain.next_seq;
        if !self.entries.is_empty() {
            if self.dirty {
                self.put(v, rng, key);
            }
            self.segment_no = self.segment_no.saturating_add(1);
            self.entries.clear();
        }
        self.segment_no = self
            .segment_no
            .max(self.floor)
            .max(head.segment_no.saturating_add(1));
        self.chain.next_seq = head.next_seq;
        self.chain.head = head.head;
        Some((head.next_seq, had))
    }

    /// The seq the next entry gets.
    pub fn next_seq(&self) -> u64 {
        self.chain.next_seq
    }

    /// Add an entry and return it (for the mirror). A full open segment is
    /// sealed first and put into the vault, to be written with the next
    /// write.
    #[allow(clippy::too_many_arguments)]
    pub fn append(
        &mut self,
        v: &mut Vault,
        rng: &mut dyn SecureRandom,
        key: &DeviceKey,
        time: u64,
        event: u16,
        ok: bool,
        item: Option<ItemId>,
        vault: Option<[u8; 16]>,
        client: &str,
        extra: &[u8],
    ) -> Option<LogEntry> {
        let e = self
            .chain
            .clone()
            .append(time, event, ok, item, vault, client, extra)
            .ok()?;
        self.push(v, rng, key, e)
    }

    /// Append a note recorded while locked (3.4).
    pub fn append_pending(
        &mut self,
        v: &mut Vault,
        rng: &mut dyn SecureRandom,
        key: &DeviceKey,
        n: &vault_core::actlog::PendingNote,
    ) -> Option<LogEntry> {
        let e = self.chain.clone().append_pending(n).ok()?;
        self.push(v, rng, key, e)
    }

    /// Put `e` (made from a copy of the chain) into the open segment and
    /// move the chain on.
    fn push(
        &mut self,
        v: &mut Vault,
        rng: &mut dyn SecureRandom,
        key: &DeviceKey,
        e: LogEntry,
    ) -> Option<LogEntry> {
        self.roll(v, rng, key, e.time);
        // The chain is the same as when the entry was made: sealing does
        // not move it.
        let made = self
            .chain
            .append(e.time, e.event, e.ok, e.item, e.vault, &e.client, &e.extra);
        debug_assert_eq!(made.as_ref().ok(), Some(&e));
        let e = made.ok()?;
        if self.entries.is_empty() {
            self.started = e.time;
        }
        self.entries.push(e.clone());
        self.dirty = true;
        self.unwritten_since.get_or_insert(e.time);
        Some(e)
    }

    /// Seal the open segment if it is full or 24 hours old (3.2): its last
    /// form is put into the vault first, so nothing is lost.
    fn roll(&mut self, v: &mut Vault, rng: &mut dyn SecureRandom, key: &DeviceKey, now: u64) {
        if self.entries.is_empty() {
            return;
        }
        let old = now.saturating_sub(self.started) >= SEAL_AFTER;
        if self.entries.len() >= MAX_ENTRIES || old {
            if self.dirty {
                self.put(v, rng, key);
            }
            if self.dirty {
                // Not put: keep it open rather than lose it.
                return;
            }
            let Some(n) = self.segment_no.checked_add(1) else {
                return;
            };
            self.segment_no = n;
            self.entries.clear();
        }
    }

    /// Whether the open segment changed since it was put into the vault.
    pub fn dirty(&self) -> bool {
        self.dirty
    }

    /// Whether there are entries no written vault file holds yet.
    pub fn unwritten(&self) -> bool {
        self.unwritten_since.is_some()
    }

    /// Whether the 6-hour write is due.
    pub fn write_due(&self, now: u64) -> bool {
        self.unwritten_since
            .is_some_and(|t| now.saturating_sub(t) >= WRITE_AFTER)
    }

    /// The vault file with everything put so far was written.
    pub fn written(&mut self) {
        if !self.dirty {
            self.unwritten_since = None;
            self.mirrored = 0;
        }
    }

    /// Sign the open segment and put it in the (in-memory) vault, to be
    /// written by the save that follows.
    pub fn put(&mut self, v: &mut Vault, rng: &mut dyn SecureRandom, key: &DeviceKey) {
        if self.entries.is_empty() {
            self.dirty = false;
            return;
        }
        let Ok(seg) = LogSegment::seal(
            key,
            &self.chain.vault_id,
            self.chain.device_id,
            self.segment_no,
            self.entries.clone(),
        ) else {
            return;
        };
        let id = segment_id(&self.chain.vault_id, self.chain.device_id, self.segment_no);
        if let Ok(bytes) = seg.to_record()
            && v.put_item(rng, &id, &bytes).is_ok()
        {
            self.dirty = false;
        }
    }

    /// The checkpoint after the newest entry.
    pub fn head(&self) -> LogHead {
        LogHead {
            segment_no: self.segment_no,
            next_seq: self.chain.next_seq,
            head: self.chain.head,
        }
    }

    /// The open segment's number (never pruned).
    pub fn segment_no(&self) -> u64 {
        self.segment_no
    }

    /// The device key fingerprint segments name.
    pub fn fingerprint(&self) -> [u8; 32] {
        self.fp
    }
}

/// How far above what this device knows it wrote a record that does not
/// verify may move segment numbering ([`LogState::open`]).
pub const MAX_JUMP: u64 = 1 << 20;
/// How far above the checkpoint a record that does not verify may move the
/// next seq.
pub const MAX_SEQ_JUMP: u64 = 1 << 28;

/// Signature checks per device in one pass.
pub const MAX_VERIFY_PER_DEVICE: usize = 1024;

/// Check `segs` (one device's, sorted) against `keys`: at most
/// [`MAX_VERIFY_PER_DEVICE`] checks for this device and `budget` in all,
/// and none after [`vault_core::actlog::MAX_BAD`] bad signatures. Returns
/// which verified; unchecked ones are `false`.
pub fn verified_flags(
    vault_id: &[u8; 16],
    segs: &[Found],
    keys: &[DevicePublic],
    budget: &mut usize,
) -> Vec<bool> {
    let mut mine = MAX_VERIFY_PER_DEVICE;
    let mut bad = 0;
    segs.iter()
        .map(|f| {
            let Some(k) = keys.iter().find(|k| k.fingerprint() == f.seg.device_fp) else {
                return false;
            };
            if *budget == 0 || mine == 0 || bad >= vault_core::actlog::MAX_BAD {
                return false;
            }
            *budget -= 1;
            mine -= 1;
            let ok = f.seg.verify(vault_id, k).is_ok();
            bad += usize::from(!ok);
            ok
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn seg(device: u64, no: u64, bytes: usize, newest: u64, verified: bool) -> SegInfo {
        let mut id = [0u8; 16];
        id[..8].copy_from_slice(&device.to_le_bytes());
        id[8..].copy_from_slice(&no.to_le_bytes());
        SegInfo {
            id,
            device,
            no,
            bytes,
            newest,
            verified,
        }
    }

    const DAY: u64 = 86_400;

    #[test]
    fn prunes_old_segments_from_the_old_end_only() {
        let now = 1000 * DAY;
        let segs = vec![
            seg(1, 0, 100, now - 200 * DAY, true),
            seg(1, 1, 100, now - 150 * DAY, true),
            seg(1, 2, 100, now - 10 * DAY, true),
            seg(1, 3, 100, now - 200 * DAY, true),
        ];
        let p = plan_prune(&segs, 90 * DAY, now);
        assert_eq!(p, vec![segs[0].id, segs[1].id]);
        // The newest is kept even when it is old.
        let p = plan_prune(&segs[..1], 90 * DAY, now);
        assert!(p.is_empty());
        // An unverified segment is never deleted, but does not hold off
        // pruning the verified ones after it.
        let mut s2 = segs.clone();
        s2[0].verified = false;
        assert_eq!(plan_prune(&s2, 90 * DAY, now), vec![segs[1].id]);
        // "Newest" is the newest verified segment: a newer unverified one
        // (forged, or under an unknown key) does not expose it to pruning.
        let s3 = vec![
            seg(1, 0, 100, now - 200 * DAY, true),
            seg(1, 1, 100, now - 200 * DAY, true),
            seg(1, 2, 100, now, false),
        ];
        assert_eq!(plan_prune(&s3, 90 * DAY, now), vec![s3[0].id]);
    }

    #[test]
    fn budgets_prune_the_biggest_verified_device_first() {
        let now = 10 * DAY;
        // Device 1: over its own budget.
        let mut segs: Vec<SegInfo> = (0..10).map(|i| seg(1, i, 20_000, now, true)).collect();
        let p = plan_prune(&segs, 90 * DAY, now);
        assert_eq!(p.len(), 4, "200 KB down to 120 KB");
        // 32 devices at the cap: the total is over 1 MiB, pruned to it.
        segs.clear();
        for d in 0..32u64 {
            for i in 0..4 {
                segs.push(seg(d, i, 32_000, now, true));
            }
        }
        let p = plan_prune(&segs, 90 * DAY, now);
        let left: usize = segs
            .iter()
            .filter(|s| !p.contains(&s.id))
            .map(|s| s.bytes)
            .sum();
        assert!(left <= TOTAL_BUDGET, "{left}");
        // Forged (unverified) bulk is not pruned, and does not steer pruning
        // onto a real device.
        let mut segs: Vec<SegInfo> = (0..40).map(|i| seg(7, i, 30_000, now, false)).collect();
        segs.push(seg(1, 0, 1000, now, true));
        segs.push(seg(1, 1, 1000, now, true));
        let p = plan_prune(&segs, 90 * DAY, now);
        assert_eq!(p, vec![segs[40].id]);
    }

    #[test]
    fn writes_after_six_hours_and_seals_after_a_day_without_loss() {
        let mut rng = vault_core::OsRandom;
        let mut v = Vault::new(&mut rng).unwrap();
        let key = DeviceKey::generate(&mut rng).unwrap();
        let mut l = LogState::open(&v, 9, &key, &[], None, LogSettings::default(), 1000);
        let t = 1000;
        l.append(
            &mut v,
            &mut rng,
            &key,
            t,
            event::UNLOCK,
            true,
            None,
            None,
            "x",
            &[1],
        )
        .unwrap();
        assert!(l.unwritten() && !l.write_due(t + WRITE_AFTER - 1) && l.write_due(t + WRITE_AFTER));
        // A day later the open segment is sealed: put into the vault first.
        let t2 = t + SEAL_AFTER;
        l.append(
            &mut v,
            &mut rng,
            &key,
            t2,
            event::LOCK,
            true,
            None,
            None,
            "x",
            b"",
        )
        .unwrap();
        assert_eq!(l.segment_no(), 1);
        let found = find_segments(&v);
        assert_eq!(found[&9].len(), 1, "segment 0 is in the vault");
        assert_eq!(found[&9][0].seg.entries.len(), 1);
        l.put(&mut v, &mut rng, &key);
        l.written();
        assert!(!l.unwritten());
        let found = find_segments(&v);
        assert_eq!(found[&9].len(), 2);
        let segs: Vec<LogSegment> = found[&9].iter().map(|f| f.seg.clone()).collect();
        let r = vault_core::actlog::verify_device_log(&v.vault_id(), 9, segs, &[key.public()]);
        assert!(r.bad.is_empty() && r.gaps.is_empty() && !r.pruned);
        assert_eq!(r.entries.len(), 2);
        // Taken up again: carries on after the newest.
        let again = LogState::open(
            &v,
            9,
            &key,
            &found[&9],
            None,
            LogSettings::default(),
            t2 + 1,
        );
        assert_eq!(again.next_seq(), 2);
    }

    fn filed(v: &mut Vault, key: &DeviceKey, no: u64, first_seq: u64) -> Found {
        let mut rng = vault_core::OsRandom;
        let mut c = Chain::start(v.vault_id(), 9, &key.public().fingerprint());
        c.next_seq = first_seq;
        let e = c
            .append(1, event::UNLOCK, true, None, None, "", b"")
            .unwrap();
        let seg = LogSegment::seal(key, &v.vault_id(), 9, no, vec![e]).unwrap();
        let rec = seg.to_record().unwrap();
        let id = segment_id(&v.vault_id(), 9, no);
        v.put_item(&mut rng, &id, &rec).unwrap();
        Found {
            id,
            seg,
            bytes: rec.len(),
        }
    }

    #[test]
    fn a_new_key_numbers_above_old_records_and_ignores_absurd_ones() {
        let mut rng = vault_core::OsRandom;
        let mut v = Vault::new(&mut rng).unwrap();
        let old = DeviceKey::generate(&mut rng).unwrap();
        let new = DeviceKey::generate(&mut rng).unwrap();
        let own = vec![filed(&mut v, &old, 0, 0), filed(&mut v, &old, 1, 1)];
        let l = LogState::open(&v, 9, &new, &own, None, LogSettings::default(), 10);
        assert_eq!((l.segment_no(), l.next_seq()), (2, 2));
        // With the checkpoint: carries on from it.
        let head = LogHead {
            segment_no: 1,
            next_seq: 5,
            head: [7; 32],
        };
        let l = LogState::open(&v, 9, &new, &own, Some(head), LogSettings::default(), 10);
        assert_eq!(
            (l.segment_no(), l.next_seq(), l.head().head),
            (2, 5, [7; 32])
        );
        // A forged record far out does not move numbering or seqs.
        let mut own2 = own.clone();
        own2.push(filed(&mut v, &old, u64::MAX - 1, u64::MAX - 5));
        let l = LogState::open(&v, 9, &new, &own2, None, LogSettings::default(), 10);
        assert_eq!((l.segment_no(), l.next_seq()), (2, 2));
    }

    #[test]
    fn a_rollback_starts_a_new_segment_from_the_checkpoint() {
        let mut rng = vault_core::OsRandom;
        let mut v = Vault::new(&mut rng).unwrap();
        let key = DeviceKey::generate(&mut rng).unwrap();
        let own = vec![filed(&mut v, &key, 0, 0)];
        let head = LogHead {
            segment_no: 3,
            next_seq: 40,
            head: [8; 32],
        };
        let mut l = LogState::open(&v, 9, &key, &own, Some(head), LogSettings::default(), 10);
        assert_eq!(l.segment_no(), 4, "never segment 0 again");
        assert_eq!(l.catch_up(&mut v, &mut rng, &key, &head), Some((40, 1)));
        let e = l
            .append(
                &mut v,
                &mut rng,
                &key,
                11,
                event::LOCK,
                true,
                None,
                None,
                "",
                b"",
            )
            .unwrap();
        assert_eq!((e.seq, e.prev), (40, [8; 32]));
        assert_eq!(l.segment_no(), 4);
    }
}
