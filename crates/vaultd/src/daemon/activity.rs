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
        self.vault.as_ref().map(|v| v.log_mirror_key(self.device))
    }

    /// Take up this device's log chain once the device key is open
    /// (activity-log.md 3.3, 3.4, 5): the vault's newest own segment, then
    /// the entries the mirror kept (a crash or a failed write before they
    /// reached the vault), the rollback check against `log-head`, and the
    /// notes made while locked. What was folded in is mirrored again under
    /// the current key; then old segments are pruned.
    pub(super) fn init_log(&mut self, pre: Option<MirrorKey>) {
        self.log = None;
        // Opened before the vault is borrowed below, and only when there
        // are notes to check (it may need the TPM).
        let standby = self
            .store
            .state_len(PENDING_FILE)
            .and_then(|_| self.open_standby())
            .map(|k| k.public());
        let (Some(v), Some(d)) = (self.vault.as_mut(), self.device_key.as_ref()) else {
            return;
        };
        let t = now();
        let head: Option<LogHead> = self
            .store
            .read_state(HEAD_FILE)
            .and_then(|b| postcard::from_bytes(&b).ok());
        let settings = LogSettings::from_setting(v.setting(core_log::SETTINGS_NAME));
        let own = find_segments(v).remove(&self.device).unwrap_or_default();
        let mut l = LogState::open(v, self.device, &d.key, &own, settings, t);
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
        let cur = v.log_mirror_key(self.device);
        let mut lost = 0;
        if let Some(n) = self.store.state_len(MIRROR_FILE) {
            let recs = if n <= MAX_MIRROR_FILE {
                core_log::parse_mirror(&self.store.read_state(MIRROR_FILE).unwrap_or_default())
            } else {
                lost = MAX_MIRROR_RECORDS as u64;
                Vec::new()
            };
            let keys: Vec<&MirrorKey> = pre.iter().chain(std::iter::once(&cur)).collect();
            let mut starts = Vec::new();
            if let Some(h) = head {
                starts.push(h.next_seq.saturating_sub(recs.len() as u64));
            }
            starts.push(in_vault);
            let (entries, n_lost) = open_mirror(&recs, &keys, &starts);
            lost += n_lost;
            for e in entries {
                // Already in the vault (the write went through, the
                // truncation did not).
                if e.seq < in_vault {
                    continue;
                }
                if let Some(e) = l.append(
                    v, rng, &d.key, e.time, e.event, e.ok, e.item, e.vault, &e.client, &e.extra,
                ) {
                    folded.push(e);
                }
            }
        }
        let mut notes = Vec::new();
        // Rollback check: the vault (with the mirror) holds fewer entries
        // than this device made. A stale copy was merged over newer data,
        // or someone deleted segments or the mirror.
        match head {
            Some(h) if h.next_seq > l.next_seq() => {
                let mut extra = h.next_seq.to_le_bytes().to_vec();
                extra.extend_from_slice(&l.next_seq().to_le_bytes());
                notes.push(extra);
            }
            None if in_vault > 0 => {
                notes.push(cleared::extra(cleared::HEAD_RESTORED, in_vault));
            }
            _ => {}
        }
        if lost > 0 {
            notes.push(cleared::extra(cleared::MIRROR_LOST, lost));
        }
        for extra in notes {
            folded.extend(note(&mut l, v, extra));
        }

        // Notes made while locked, signed with the standby key.
        if let Some(n) = self.store.state_len(PENDING_FILE) {
            let file = if n <= MAX_PENDING_FILE {
                PendingFile::parse(&self.store.read_state(PENDING_FILE).unwrap_or_default())
            } else {
                PendingFile {
                    dropped: core_log::MAX_PENDING as u64,
                    notes: Vec::new(),
                }
            };
            let vault_id = v.vault_id();
            let mut refused = 0u64;
            for b in &file.notes {
                let opened = standby
                    .as_ref()
                    .and_then(|k| PendingNote::open(b, k, &vault_id, self.device).ok());
                match opened {
                    Some(n) => folded.extend(l.append_pending(v, rng, &d.key, &n)),
                    None => refused += 1,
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

        // Mirror what was folded in afresh, under the current key, then
        // drop the notes (a crash between the two folds the notes twice,
        // never loses them).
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
            if self.store.write_state(MIRROR_FILE, &file).is_err() {
                eprintln!("vaultd: could not write the activity log mirror");
            }
        }
        self.store.remove_state(PENDING_FILE);
        if let Ok(b) = postcard::to_allocvec(&l.head()) {
            let _ = self.store.write_state(HEAD_FILE, &b);
        }
        self.log = Some(l);
        self.prune_logs();
    }

    /// Delete old log segments (activity-log.md 5 "Prune" and the budgets):
    /// see [`plan_prune`]. Segments are checked against this device's key
    /// or the registry key of their device first; unverified ones are never
    /// deleted. The deletes go with the next write.
    fn prune_logs(&mut self) {
        let (Some(v), Some(l)) = (self.vault.as_ref(), self.log.as_ref()) else {
            return;
        };
        let vault_id = v.vault_id();
        let keep = u64::from(l.settings.keep_days) * 86_400;
        let open_no = l.segment_no();
        let all = find_segments(v);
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
            && let Ok(rec) = v.log_mirror_key(self.device).seal(rng, &e)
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

    /// The activity log's privacy settings.
    pub(super) fn activity_settings(&mut self) -> R<Response> {
        let s = LogSettings::from_setting(self.vault()?.setting(core_log::SETTINGS_NAME));
        Ok(Response::ActivitySettings {
            full_detail: s.full_detail,
            keep_days: s.keep_days,
        })
    }

    /// Change the privacy settings. Old entries are not rewritten; a
    /// shorter retention prunes at the next unlock. The change is logged.
    pub(super) fn set_activity_settings(
        &mut self,
        full_detail: bool,
        keep_days: u16,
    ) -> R<Response> {
        let s = LogSettings {
            version: 1,
            full_detail,
            keep_days,
        };
        let value = s
            .to_setting()
            .ok_or("keep the activity log for 30, 90 or 365 days")?;
        self.vault()?
            .set_setting(core_log::SETTINGS_NAME, Some(&value))
            .map_err(e)?;
        if let Some(l) = self.log.as_mut() {
            l.settings = s;
        }
        self.log_code(
            event::SETTINGS,
            true,
            None,
            "vaultd",
            &core_log::setting_hash(core_log::SETTINGS_NAME),
        );
        self.save()?;
        self.activity_settings()
    }

    /// Every device's log in this vault (activity-log.md 5 "Verify"): this
    /// device's segments checked with its own key, other devices' with the
    /// key in their signed registry record. Registered devices with no log
    /// are listed as such. Bounded: at most [`MAX_SEGMENTS_SHOWN`] newest
    /// segments per device and [`MAX_VERIFY`] signature checks in all.
    pub(super) fn activity_all(&mut self) -> R<(Vec<vault_ipc::DeviceLog>, [u8; 16])> {
        use vault_core::actlog::verify_device_log;
        self.put_log();
        let v = self.vault.as_ref().ok_or("vault is locked")?;
        let vault_id = v.vault_id();
        let all = find_segments(v);
        let mut budget = MAX_VERIFY;
        let mut out = Vec::new();
        for (device_id, mut segs) in all {
            let own = device_id == self.device;
            let (keys, name, warning) = self.log_keys(device_id);
            let mut notes: Vec<String> = Vec::new();
            let cap = if keys.is_empty() {
                MAX_SEGMENTS_SHOWN
            } else {
                MAX_SEGMENTS_SHOWN.min(budget)
            };
            if segs.len() > cap {
                segs.drain(..segs.len() - cap);
                notes.push(format!("only the newest {cap} segments were checked"));
            }
            if !keys.is_empty() {
                budget -= segs.len();
            }
            let raw: Vec<Vec<u8>> = segs
                .iter()
                .filter_map(|f: &Found| f.seg.to_record().ok())
                .collect();
            let only: Vec<_> = segs.into_iter().map(|f| f.seg).collect();
            let (status, entries) = if !keys.is_empty() && only.is_empty() {
                (
                    "unverified: not checked, the vault holds more log segments than one \
                     view checks"
                        .to_owned(),
                    Vec::new(),
                )
            } else if keys.is_empty() {
                (
                    "unverified: no registry record for this device, so its entries \
                     cannot be checked or shown"
                        .to_owned(),
                    Vec::new(),
                )
            } else {
                let r = verify_device_log(&vault_id, device_id, only, &keys);
                let mut s = if !r.bad.is_empty() {
                    format!(
                        "broken: segment(s) {:?} do not check (edited, or two devices \
                         with one id)",
                        r.bad
                    )
                } else if !r.gaps.is_empty() {
                    let g: Vec<String> = r.gaps.iter().map(|(a, b)| format!("{a}-{b}")).collect();
                    format!("gap: entries {} are missing", g.join(", "))
                } else if !r.foreign.is_empty() {
                    String::from("unverified")
                } else {
                    String::from("intact")
                };
                if !r.foreign.is_empty() {
                    notes.push(format!(
                        "segment(s) {:?} are signed by a key the registry does not list for \
                         this device (an earlier key, or forged); not shown",
                        r.foreign
                    ));
                }
                if r.pruned {
                    notes.push("older history pruned".into());
                }
                s.extend(notes.iter().map(|n| format!("; {n}")));
                notes.clear();
                (s, r.entries)
            };
            let mut status = status;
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
        // Registered devices that wrote no log: an older version, or not
        // unlocked since this one.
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
                status: "no log: an older version, or not unlocked since this version".into(),
                entries: Vec::new(),
                key: Some(r.device_pub.to_bytes()),
                segments: Vec::new(),
            });
        }
        Ok((out, vault_id))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_core::actlog::Chain;

    #[test]
    fn mirror_runs_open_from_a_known_start_under_either_key() {
        let mut rng = OsRandom;
        let v0 = Vault::new(&mut rng).unwrap();
        let k0 = v0.log_mirror_key(7);
        let k1 = Vault::new(&mut rng).unwrap().log_mirror_key(7);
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
        let parsed = core_log::parse_mirror(&file);
        let (got, lost) = open_mirror(&parsed, &[&k0, &k1], &[3, 40]);
        assert_eq!((got, lost), (es.clone(), 0));
        let (got, lost) = open_mirror(&parsed, &[&k0], &[40]);
        assert_eq!(got.len(), 2);
        assert_eq!(lost, 1);
        // No start fits: nothing opens.
        assert_eq!(open_mirror(&parsed, &[&k0, &k1], &[41]).1, 3);
    }
}
