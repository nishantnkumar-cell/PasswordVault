//! The daemon's use of the activity log (docs/design/activity-log.md):
//! taking up the chain at unlock with what the encrypted `log-mirror` and
//! the signed `log-pending` notes hold, appending, the 6-hour write,
//! pruning, the privacy settings, and the viewer, which checks other
//! devices' logs against the device registry.
//!
//! Everything read from the vault or the state directory is treated as
//! hostile: a revoked or stolen device holds the vault key and can write
//! any record, setting or mirror record. Work is bounded
//! ([`crate::actlog::MAX_RECORDS`], [`crate::actlog::MAX_VERIFY`]), and
//! nothing is pruned or shown as checked before its signature is checked.

use vault_core::actlog::{
    self as core_log, LogEntry, LogSettings, MAX_MIRROR_RECORDS, MIRROR_MAGIC, MirrorKey,
    MirrorRecord, PendingFile, PendingNote, cleared, event, factor,
};
use vault_core::device::DevicePublic;

use super::*;
use crate::actlog::{
    Found, HEAD_FILE, LogHead, LogState, MAX_VERIFY, MIRROR_FILE, PENDING_FILE, SegInfo,
    find_segments, plan_prune, verified_flags,
};

/// Largest mirror file read: the record cap at the largest record size.
const MAX_MIRROR_FILE: u64 = (MAX_MIRROR_RECORDS as u64) * 700 + 8;
/// Largest pending file read.
const MAX_PENDING_FILE: u64 = (core_log::MAX_PENDING as u64) * 8200 + 16;
/// Entries listed per device in the viewer.
const MAX_SHOWN: usize = 10_000;
/// Segments checked per device in the viewer.
const MAX_SEGMENTS_SHOWN: usize = 4096;
/// Registry records looked at for devices without a log.
const MAX_REGISTRY: usize = 1024;
/// Seconds between tries of a 6-hour write that failed.
const WRITE_RETRY: u64 = 600;
/// Where a mirror file that is not one is set aside.
const MIRROR_BAD: &str = "log-mirror.bad";
/// The privacy settings this device applied (not synced).
const SETTINGS_FILE: &str = "log-settings";

/// The factor kind byte (activity-log.md 3.5) of an unlock method.
pub(super) fn factor_of(m: &UnlockMethod) -> u8 {
    match m {
        UnlockMethod::Password { .. } => factor::PASSWORD,
        UnlockMethod::Fido2 { .. } => factor::FIDO2,
        UnlockMethod::Tpm { .. } => factor::TPM,
        UnlockMethod::Passkey { .. } => factor::PASSKEY,
        UnlockMethod::Recovery { .. } => factor::RECOVERY,
        UnlockMethod::Hello => factor::QUICK,
    }
}

/// Open the mirror's records: the first record fixes where the run starts
/// (one of `starts`), then record `i` must be entry `start + i`, under any
/// of `keys`. Returns the entries and how many records did not open.
fn open_mirror(recs: &[MirrorRecord], keys: &[&MirrorKey], starts: &[u64]) -> (Vec<LogEntry>, u64) {
    let Some(first) = recs.first() else {
        return (Vec::new(), 0);
    };
    let open = |r: &MirrorRecord, seq: u64| keys.iter().find_map(|k| k.open(r, seq).ok());
    let Some(start) = starts.iter().copied().find(|s| open(first, *s).is_some()) else {
        return (Vec::new(), recs.len() as u64);
    };
    let mut out = Vec::new();
    let mut lost = 0;
    for (i, r) in recs.iter().enumerate() {
        match start.checked_add(i as u64).and_then(|seq| open(r, seq)) {
            Some(e) => out.push(e),
            None => lost += 1,
        }
    }
    (out, lost)
}

impl Daemon {
    /// The mirror key under the vault key as unlocked, before a merge can
    /// take a newer one: mirror records written before a rotation made
    /// elsewhere open with it.
    pub(super) fn pre_merge_mirror_key(&self) -> Option<MirrorKey> {
        let (v, d) = (self.vault.as_ref()?, self.device_key.as_ref()?);
        Some(v.log_mirror_key(self.device, &d.key))
    }

    /// Take up this device's log chain once the device key is open
    /// (activity-log.md 3.3, 3.4, 5): the vault's newest own segment, then
    /// the entries the mirror kept (a crash or a failed write before they
    /// reached the vault), the rollback check against `log-head`, and the
    /// notes made while locked. What was folded in is mirrored again under
    /// the current key; the notes file is removed only once its notes are
    /// checked and mirrored. Then the synced privacy settings are applied
    /// as far as they do not reduce the log, and old segments are pruned.
    pub(super) fn init_log(&mut self, pre: Option<MirrorKey>) {
        self.log = None;
        // Opened before the vault is borrowed below, and only when there
        // are notes to check (it may need the TPM).
        let standby = self
            .store
            .state_len(PENDING_FILE)
            .and_then(|_| self.open_standby())
            .map(|k| k.public());
        let applied_before = self.applied_log_settings();
        let (Some(v), Some(d)) = (self.vault.as_mut(), self.device_key.as_ref()) else {
            return;
        };
        let t = now();
        let head: Option<LogHead> = self
            .store
            .read_state(HEAD_FILE)
            .and_then(|b| postcard::from_bytes(&b).ok());
        let synced = LogSettings::from_setting(v.setting(core_log::SETTINGS_NAME));
        let applied = applied_before.unwrap_or_default();
        let effective = applied.without_reductions(&synced);
        let own = find_segments(v).remove(&self.device).unwrap_or_default();
        let mut l = LogState::open(v, self.device, &d.key, &own, head, effective, t);
        drop(own);
        let in_vault = l.next_seq();
        let mut folded: Vec<LogEntry> = Vec::new();
        let rng = &mut OsRandom;
        let note = |l: &mut LogState, v: &mut Vault, extra: Vec<u8>| {
            let rng = &mut OsRandom;
            l.append(
                v,
                rng,
                &d.key,
                t,
                event::LOG_CLEARED,
                false,
                None,
                None,
                "vaultd",
                &extra,
            )
        };

        // The mirror: entries made while unlocked that no written vault holds.
        let cur = v.log_mirror_key(self.device, &d.key);
        let mut lost = 0u64;
        let mut unreadable = None;
        // A mirror that could not be read is left for the next unlock.
        let mut keep_mirror = false;
        if let Some(n) = self.store.state_len(MIRROR_FILE) {
            let bytes = if n <= MAX_MIRROR_FILE {
                self.store.read_state(MIRROR_FILE)
            } else {
                Some(Vec::new())
            };
            match bytes {
                None => keep_mirror = true,
                Some(b) => {
                    let p = core_log::parse_mirror(&b);
                    if n > MAX_MIRROR_FILE || p.bad_magic {
                        // Not a mirror this daemon wrote: kept aside, not read.
                        unreadable = Some(n);
                        if self.store.rename_state(MIRROR_FILE, MIRROR_BAD).is_err() {
                            keep_mirror = true;
                        }
                    }
                    if p.trailing > 0 && !p.bad_magic {
                        // A torn last record (a crash while appending).
                        lost += 1;
                    }
                    let keys: Vec<&MirrorKey> = pre.iter().chain(std::iter::once(&cur)).collect();
                    let mut starts = Vec::new();
                    if let Some(h) = head {
                        starts.push(h.next_seq.saturating_sub(p.records.len() as u64));
                    }
                    starts.push(in_vault);
                    let (entries, n_lost) = open_mirror(&p.records, &keys, &starts);
                    lost += n_lost;
                    for e in entries {
                        // Already in the vault (the write went through, the
                        // truncation did not).
                        if e.seq < in_vault {
                            continue;
                        }
                        if let Some(e) = l.append(
                            v, rng, &d.key, e.time, e.event, e.ok, e.item, e.vault, &e.client,
                            &e.extra,
                        ) {
                            folded.push(e);
                        }
                    }
                }
            }
        }
        let mut notes = Vec::new();
        // Rollback check: the vault (with the mirror) holds fewer entries
        // than this device made. A stale copy was merged over newer data,
        // or someone deleted segments or the mirror. The chain carries on
        // from the checkpoint in a new segment: nothing is used twice.
        match head {
            Some(h) => {
                if let Some((was, had)) = l.catch_up(v, rng, &d.key, &h) {
                    let mut extra = was.to_le_bytes().to_vec();
                    extra.extend_from_slice(&had.to_le_bytes());
                    notes.push(extra);
                }
            }
            None if in_vault > 0 => {
                notes.push(cleared::extra(cleared::HEAD_RESTORED, in_vault));
            }
            None => {}
        }
        if lost > 0 {
            notes.push(cleared::extra(cleared::MIRROR_LOST, lost));
        }
        if let Some(n) = unreadable {
            notes.push(cleared::extra(cleared::MIRROR_UNREADABLE, n));
        }
        for extra in notes {
            folded.extend(note(&mut l, v, extra));
        }

        // Notes made while locked, signed with the standby key. Without the
        // standby key (its file did not open, or the TPM did not answer)
        // they cannot be checked: the file stays for the next unlock.
        let mut pending_done = true;
        if let Some(n) = self.store.state_len(PENDING_FILE) {
            let bytes = if n <= MAX_PENDING_FILE {
                self.store.read_state(PENDING_FILE)
            } else {
                None
            };
            match (standby.as_ref(), bytes) {
                (Some(k), Some(b)) => {
                    let file = PendingFile::parse(&b);
                    let vault_id = v.vault_id();
                    let mut refused = 0u64;
                    for b in &file.notes {
                        match PendingNote::open(b, k, &vault_id, self.device) {
                            Ok(n) => folded.extend(l.append_pending(v, rng, &d.key, &n)),
                            Err(_) => refused += 1,
                        }
                    }
                    if file.dropped > 0 {
                        folded.extend(note(
                            &mut l,
                            v,
                            cleared::extra(cleared::PENDING_DROPPED, file.dropped),
                        ));
                    }
                    if refused > 0 {
                        folded.extend(note(
                            &mut l,
                            v,
                            cleared::extra(cleared::PENDING_REFUSED, refused),
                        ));
                    }
                }
                _ => pending_done = false,
            }
        }

        // Mirror what was folded in afresh, under the current key; then
        // drop the notes, but only if that worked (a crash between the two
        // folds the notes twice, never loses them).
        if !keep_mirror {
            if folded.is_empty() {
                self.store.remove_state(MIRROR_FILE);
            } else {
                let mut file = MIRROR_MAGIC.to_vec();
                for e in folded.iter().take(MAX_MIRROR_RECORDS) {
                    if let Ok(r) = cur.seal(rng, e) {
                        file.extend_from_slice(&r);
                        l.mirrored += 1;
                    }
                }
                let complete = folded.len() <= MAX_MIRROR_RECORDS;
                if self.store.write_state(MIRROR_FILE, &file).is_err() || !complete {
                    eprintln!("vaultd: could not mirror the activity log; notes are kept");
                    pending_done = false;
                }
            }
        } else if !folded.is_empty() {
            pending_done = false;
        }
        if pending_done {
            self.store.remove_state(PENDING_FILE);
        }
        if let Ok(b) = postcard::to_allocvec(&l.head()) {
            let _ = self.store.write_state(HEAD_FILE, &b);
        }
        self.log = Some(l);
        // Settings from another device that add detail or keep longer are
        // applied at once, and logged here with the old and new values.
        if applied_before != Some(effective) {
            self.apply_log_settings(&applied, &effective);
        }
        self.prune_logs();
    }

    /// The privacy settings this device applied (a local file, not
    /// synced), if it ever did.
    fn applied_log_settings(&self) -> Option<LogSettings> {
        let b = self.store.read_state(SETTINGS_FILE)?;
        Some(LogSettings::from_setting(Some(&b)))
    }

    /// Apply `new` on this device: kept locally, used from now on, and the
    /// change logged with the old and new values.
    fn apply_log_settings(&mut self, old: &LogSettings, new: &LogSettings) {
        if let Some(b) = new.to_setting()
            && let Err(err) = self.store.write_state(SETTINGS_FILE, &b)
        {
            eprintln!("vaultd: could not keep the activity log settings: {err}");
        }
        if let Some(l) = self.log.as_mut() {
            l.settings = *new;
        }
        if old != new {
            self.log_code(
                event::SETTINGS,
                true,
                None,
                "vaultd",
                &core_log::settings_change_extra(old, new),
            );
        }
    }

    /// Delete old log segments (activity-log.md 5 "Prune" and the budgets):
    /// see [`plan_prune`]. This device's segments are checked first, then
    /// the others against the registry key of their device, each within a
    /// per-device and an overall signature budget; unverified segments are
    /// never deleted. The deletes go with the next write.
    fn prune_logs(&mut self) {
        let (Some(v), Some(l)) = (self.vault.as_ref(), self.log.as_ref()) else {
            return;
        };
        let vault_id = v.vault_id();
        let keep = u64::from(l.settings.keep_days) * 86_400;
        let open_no = l.segment_no();
        let mut all: Vec<(u64, Vec<Found>)> = find_segments(v).into_iter().collect();
        all.sort_by_key(|(dev, _)| *dev != self.device);
        let mut budget = MAX_VERIFY;
        let mut infos = Vec::new();
        for (dev, segs) in &all {
            let (keys, _, _) = self.log_keys(*dev);
            let flags = verified_flags(&vault_id, segs, &keys, &mut budget);
            for (f, ok) in segs.iter().zip(flags) {
                infos.push(SegInfo {
                    id: f.id,
                    device: *dev,
                    no: f.seg.segment_no,
                    bytes: f.bytes,
                    newest: f.seg.entries.last().map_or(0, |e| e.time),
                    // This device's open segment is never pruned.
                    verified: ok && !(*dev == self.device && f.seg.segment_no >= open_no),
                });
            }
        }
        let gone = plan_prune(&infos, keep, now());
        if gone.is_empty() {
            return;
        }
        let Some(v) = self.vault.as_mut() else { return };
        for id in &gone {
            let _ = v.remove_item(id);
        }
    }

    /// Keys a device's segments are checked with, its registry name, and a
    /// warning about its registry record. This device: its own key only (a
    /// record filed under its id by anyone else is not believed). Others:
    /// the key in their signed registry record, if one verifies.
    fn log_keys(&self, dev: u64) -> (Vec<DevicePublic>, Option<String>, Option<&'static str>) {
        let rec = self.vault.as_ref().and_then(|v| {
            let name = registry::setting_name(dev);
            DeviceRecord::open(&name, v.setting(&name)?).ok()
        });
        if dev == self.device {
            let Some(d) = self.device_key.as_ref() else {
                return (Vec::new(), None, None);
            };
            let me = d.key.public();
            let name = rec.filter(|r| r.device_pub == me).map(|r| r.name);
            return (vec![me], name, None);
        }
        let Some(r) = rec.filter(|r| r.device_id == dev) else {
            return (Vec::new(), None, None);
        };
        let mut seen =
            registry::Seen::from_bytes(&self.store.read_state("registry-seen").unwrap_or_default());
        let warning = match seen.observe(&r) {
            registry::Standing::Fine => None,
            registry::Standing::RolledBack => {
                Some("its registry record is older than one seen before")
            }
            registry::Standing::KeyChanged => {
                Some("its device key changed without a new key epoch")
            }
        };
        (vec![r.device_pub], Some(r.name), warning)
    }

    /// Add an entry to the synced log for a word of the local activity log.
    pub(super) fn log_event(
        &mut self,
        word: &str,
        ok: bool,
        item: Option<ItemId>,
        who: &str,
        extra: &[u8],
    ) {
        if let Some(code) = crate::actlog::code_for(word) {
            self.log_code(code, ok, item, who, extra);
        }
    }

    /// Append an entry (activity-log.md 5 "Append"): to the open segment,
    /// the encrypted mirror and `log-head`. The detail setting is applied
    /// here: at "unlocks only", item events are not logged and no entry
    /// names an item.
    pub(super) fn log_code(
        &mut self,
        code: u16,
        ok: bool,
        item: Option<ItemId>,
        who: &str,
        extra: &[u8],
    ) {
        let (Some(l), Some(v), Some(d)) = (
            self.log.as_mut(),
            self.vault.as_mut(),
            self.device_key.as_ref(),
        ) else {
            return;
        };
        if !l.settings.logs(code) {
            return;
        }
        let item = item.filter(|_| l.settings.full_detail);
        let rng = &mut OsRandom;
        let Some(e) = l.append(v, rng, &d.key, now(), code, ok, item, None, who, extra) else {
            return;
        };
        if l.mirrored < MAX_MIRROR_RECORDS
            && let Ok(rec) = v.log_mirror_key(self.device, &d.key).seal(rng, &e)
        {
            match self.store.append_state(MIRROR_FILE, &MIRROR_MAGIC, &rec) {
                Ok(()) => l.mirrored += 1,
                Err(err) => eprintln!("vaultd: could not append to the activity log mirror: {err}"),
            }
        }
        if let Ok(b) = postcard::to_allocvec(&l.head()) {
            let _ = self.store.write_state(HEAD_FILE, &b);
        }
    }

    /// A failed unlock attempt (a wrong guess). While unlocked it goes into
    /// the chain; while locked it is a pending note signed with the standby
    /// key, with only the factor kind (activity-log.md 3.4).
    pub(super) fn note_failed_unlock(&mut self, kind: u8, vault_id: [u8; 16]) {
        if self.log.is_some() {
            self.log_code(event::UNLOCK_FAILED, false, None, "", &[kind]);
            return;
        }
        let Some(key) = self.open_standby() else {
            return;
        };
        let n = PendingNote {
            time: now(),
            event: event::UNLOCK_FAILED,
            ok: false,
            extra: vec![kind],
        };
        let Ok(signed) = n.sign(&key, &vault_id, self.device) else {
            return;
        };
        let mut f = match self.store.state_len(PENDING_FILE) {
            Some(len) if len <= MAX_PENDING_FILE => {
                PendingFile::parse(&self.store.read_state(PENDING_FILE).unwrap_or_default())
            }
            _ => PendingFile::default(),
        };
        f.push(signed);
        if let Err(err) = self.store.write_state(PENDING_FILE, &f.to_bytes()) {
            eprintln!("vaultd: could not keep a note of a failed unlock: {err}");
        }
    }

    /// Put the open log segment into the vault, just before a write.
    pub(super) fn put_log(&mut self) {
        let (Some(l), Some(v), Some(d)) = (
            self.log.as_mut(),
            self.vault.as_mut(),
            self.device_key.as_ref(),
        ) else {
            return;
        };
        if l.dirty() {
            l.put(v, &mut OsRandom, &d.key);
        }
    }

    /// The vault file was written: the mirror's entries are in it.
    pub(super) fn log_written(&mut self) {
        if let Some(l) = self.log.as_mut() {
            l.written();
            if !l.unwritten() {
                self.store.remove_state(MIRROR_FILE);
            }
        }
    }

    /// Whether the log has entries no written vault file holds.
    pub(super) fn log_unwritten(&self) -> bool {
        self.log.as_ref().is_some_and(LogState::unwritten)
    }

    /// The 6-hour write (activity-log.md 3.2), from the periodic tick. Like
    /// the write at lock, it is skipped if the file changed behind the
    /// daemon's back.
    pub(super) fn log_tick(&mut self) {
        let t = now();
        let due = self.log.as_ref().is_some_and(|l| {
            l.write_due(t)
                && l.last_write_try
                    .is_none_or(|w| t.saturating_sub(w) >= WRITE_RETRY)
        });
        if !due || self.file_digest.is_none() || self.file_digest != self.store.file_digest() {
            return;
        }
        if let Some(l) = self.log.as_mut() {
            l.last_write_try = Some(t);
        }
        if let Err(err) = self.save() {
            eprintln!("vaultd: could not write the activity log: {err}");
        }
    }

    /// Lock, logging why first (activity-log.md 3.5, event 3).
    pub fn lock_because(&mut self, reason: u8) {
        self.log_code(event::LOCK, true, None, "vaultd", &[reason]);
        self.lock();
    }

    /// The privacy settings as applied here, and synced ones that would log
    /// less and wait for this device's user to confirm them.
    fn log_settings_now(&self) -> R<(LogSettings, Option<LogSettings>)> {
        let v = self.vault.as_ref().ok_or("vault is locked")?;
        let synced = LogSettings::from_setting(v.setting(core_log::SETTINGS_NAME));
        let applied = match self.log.as_ref() {
            Some(l) => l.settings,
            None => self
                .applied_log_settings()
                .unwrap_or_default()
                .without_reductions(&synced),
        };
        Ok((applied, (synced != applied).then_some(synced)))
    }

    /// The activity log's privacy settings.
    pub(super) fn activity_settings(&mut self) -> R<Response> {
        let (s, pending) = self.log_settings_now()?;
        Ok(Response::ActivitySettings {
            full_detail: s.full_detail,
            keep_days: s.keep_days,
            pending: pending.map(|p| (p.full_detail, p.keep_days)),
        })
    }

    /// Change the privacy settings, or confirm here what another device
    /// set. Less detail or a shorter time needs `proof` (activity-log.md
    /// 2): someone who only has the vault key, or a client that is merely
    /// paired, cannot blind or shorten the log. Old entries are not
    /// rewritten; a shorter time prunes at the next unlock. The change is
    /// logged with the old and new values.
    pub(super) fn set_activity_settings(
        &mut self,
        full_detail: bool,
        keep_days: u16,
        proof: Option<UnlockMethod>,
    ) -> R<Response> {
        let new = LogSettings {
            version: 1,
            full_detail,
            keep_days,
        };
        let value = new
            .to_setting()
            .ok_or("keep the activity log for 30, 90 or 365 days")?;
        let (applied, _) = self.log_settings_now()?;
        if applied.reduced_by(&new) {
            let m = proof.ok_or(
                "logging less, or keeping the activity log for a shorter time, needs your \
                 master password",
            )?;
            self.prove(&m)?;
        }
        self.vault()?
            .set_setting(core_log::SETTINGS_NAME, Some(&value))
            .map_err(e)?;
        self.apply_log_settings(&applied, &new);
        self.save()?;
        self.activity_settings()
    }

    /// Every device's log in this vault (activity-log.md 5 "Verify"): this
    /// device's segments first, checked with its own key, then other
    /// devices' with the key in their signed registry record. That key is
    /// trust on first use (anyone with the vault key can file a record), so
    /// another device's log is never called plainly intact. Registered
    /// devices with no log are listed as missing. Bounded: at most
    /// [`MAX_SEGMENTS_SHOWN`] newest segments per device,
    /// [`crate::actlog::MAX_VERIFY_PER_DEVICE`] signature checks per device
    /// and [`MAX_VERIFY`] in all, and none after
    /// [`vault_core::actlog::MAX_BAD`] bad signatures of one device.
    pub(super) fn activity_all(&mut self) -> R<(Vec<vault_ipc::DeviceLog>, [u8; 16])> {
        use vault_core::actlog::verify_device_log_bounded;
        self.put_log();
        let v = self.vault.as_ref().ok_or("vault is locked")?;
        let vault_id = v.vault_id();
        let mut all: Vec<(u64, Vec<Found>)> = find_segments(v).into_iter().collect();
        all.sort_by_key(|(dev, _)| *dev != self.device);
        let mut budget = MAX_VERIFY;
        let mut out = Vec::new();
        for (device_id, mut segs) in all {
            let own = device_id == self.device;
            let (keys, name, warning) = self.log_keys(device_id);
            let mut notes: Vec<String> = Vec::new();
            if segs.len() > MAX_SEGMENTS_SHOWN {
                segs.drain(..segs.len() - MAX_SEGMENTS_SHOWN);
                notes.push(format!(
                    "only the newest {MAX_SEGMENTS_SHOWN} segments were looked at"
                ));
            }
            let raw: Vec<Vec<u8>> = segs
                .iter()
                .filter_map(|f: &Found| f.seg.to_record().ok())
                .collect();
            let only: Vec<_> = segs.into_iter().map(|f| f.seg).collect();
            let (mut status, entries) = if keys.is_empty() {
                (
                    "unverified: no registry record for this device, so its entries \
                     cannot be checked or shown"
                        .to_owned(),
                    Vec::new(),
                )
            } else {
                let mine = budget.min(crate::actlog::MAX_VERIFY_PER_DEVICE);
                let r = verify_device_log_bounded(&vault_id, device_id, only, &keys, mine);
                budget -= r.checks.min(budget);
                let s = if !r.bad.is_empty() {
                    format!(
                        "broken: segment(s) {:?} do not check (edited, forged, or two devices \
                         with one id)",
                        r.bad
                    )
                } else if !r.gaps.is_empty() {
                    let g: Vec<String> = r.gaps.iter().map(|(a, b)| format!("{a}-{b}")).collect();
                    format!("gap: entries {} are missing", g.join(", "))
                } else if !r.foreign.is_empty() || !r.unchecked.is_empty() {
                    String::from("unverified")
                } else if own {
                    String::from("intact")
                } else {
                    String::from("chain intact")
                };
                if !r.foreign.is_empty() {
                    notes.push(format!(
                        "segment(s) {:?} are signed by a key {} (an earlier key, or forged); \
                         not shown",
                        r.foreign,
                        if own {
                            "this device does not hold"
                        } else {
                            "the registry does not list for this device"
                        }
                    ));
                }
                if !r.unchecked.is_empty() {
                    notes.push(format!(
                        "segment(s) {:?} not checked (too many bad signatures, or the check \
                         limit); not shown",
                        r.unchecked
                    ));
                }
                if r.pruned {
                    notes.push("older history pruned".into());
                }
                (s, r.entries)
            };
            if !own && !keys.is_empty() {
                notes.push(
                    "signatures match the device key in its registry record, which is not \
                     verified (trust on first use: compare its safety code in the device list)"
                        .into(),
                );
            }
            for n in notes {
                status.push_str("; ");
                status.push_str(&n);
            }
            if let Some(w) = warning {
                status.push_str("; registry warning: ");
                status.push_str(w);
            }
            let skip = entries.len().saturating_sub(MAX_SHOWN);
            let mut view = Vec::new();
            for e in entries.into_iter().skip(skip) {
                let title = e
                    .item
                    .and_then(|id| self.item(&id).ok().map(|i| i.title.clone()));
                view.push(vault_ipc::LogLine {
                    seq: e.seq,
                    time: e.time,
                    event: crate::actlog::event_name(e.event).to_owned(),
                    ok: e.ok,
                    item: e.item,
                    title,
                    detail: crate::actlog::detail(&e),
                    client: e.client,
                });
            }
            out.push(vault_ipc::DeviceLog {
                device_id,
                own,
                name,
                status,
                entries: view,
                key: keys.first().map(DevicePublic::to_bytes),
                segments: raw,
            });
        }
        // Registered devices with no log: an older version, not unlocked
        // since this one, or their log was deleted.
        let v = self.vault.as_ref().ok_or("vault is locked")?;
        let silent: Vec<DeviceRecord> = v
            .settings_with_prefix(registry::SETTING_PREFIX)
            .filter(|(n, _)| registry::name_shape_ok(n))
            .take(MAX_REGISTRY)
            .filter_map(|(n, b)| DeviceRecord::open(n, b).ok())
            .filter(|r| !out.iter().any(|d| d.device_id == r.device_id))
            .collect();
        for r in silent {
            out.push(vault_ipc::DeviceLog {
                device_id: r.device_id,
                own: r.device_id == self.device,
                name: Some(r.name),
                status: format!(
                    "{NO_LOG}: this registered device has no log in the vault \
                                 (an older version, not unlocked since this version, or its \
                                 log was deleted)"
                ),
                entries: Vec::new(),
                key: Some(r.device_pub.to_bytes()),
                segments: Vec::new(),
            });
        }
        Ok((out, vault_id))
    }
}

/// How a registered device without a log is reported.
pub const NO_LOG: &str = "missing or never written";

#[cfg(test)]
mod tests {
    use super::*;
    use vault_core::actlog::Chain;

    #[test]
    fn mirror_runs_open_from_a_known_start_under_either_key() {
        let mut rng = OsRandom;
        let v0 = Vault::new(&mut rng).unwrap();
        let dk = vault_core::device::DeviceKey::generate(&mut rng).unwrap();
        let k0 = v0.log_mirror_key(7, &dk);
        let k1 = Vault::new(&mut rng).unwrap().log_mirror_key(7, &dk);
        let mut c = Chain::start([1; 16], 7, &[2; 32]);
        c.next_seq = 40;
        let es: Vec<LogEntry> = (0..3)
            .map(|i| {
                c.append(i, event::FILL, true, None, None, "x", b"")
                    .unwrap()
            })
            .collect();
        let recs = vec![
            k0.seal(&mut rng, &es[0]).unwrap(),
            k1.seal(&mut rng, &es[1]).unwrap(),
            k0.seal(&mut rng, &es[2]).unwrap(),
        ];
        let mut file = MIRROR_MAGIC.to_vec();
        for r in &recs {
            file.extend_from_slice(r);
        }
        let parsed = core_log::parse_mirror(&file).records;
        let (got, lost) = open_mirror(&parsed, &[&k0, &k1], &[3, 40]);
        assert_eq!((got, lost), (es.clone(), 0));
        let (got, lost) = open_mirror(&parsed, &[&k0], &[40]);
        assert_eq!(got.len(), 2);
        assert_eq!(lost, 1);
        // No start fits: nothing opens.
        assert_eq!(open_mirror(&parsed, &[&k0, &k1], &[41]).1, 3);
    }
}
