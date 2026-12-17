//! Revoke device (docs/design/device-management.md 4.2). The client drives
//! it in three requests, because the server part (step 3) is done by the
//! client through `vault-cloud`, and must come before the keys change:
//!
//! 1. `DeviceRevoke`: strong authentication (step 1), the contest check
//!    and the revocation and decision records (step 2), and a state file
//!    `revoke-in-progress` so a crash or an unreachable server can be
//!    picked up again; answers with what the client must do on the server.
//! 2. `DeviceRevokeServer`: what the client did (step 3).
//! 3. `DeviceRevokeFinish`: authentication again, then the vault key
//!    rotation (step 4), owned shared collections re-keyed (step 6) and the
//!    items marked as exposed (step 10); written and synced (step 11).
//!
//! Every step can run again: sending `DeviceRevoke` for the same device
//! resumes, skipping what is done.

use serde::{Deserialize, Serialize};
use vault_core::device::DevicePublic;
use vault_core::revocation::{
    self, Analysis, Auth, DeviceDecision, DeviceRevocation, Ledger, Reason, State, Verdict,
};
use vault_ipc::{RevokeAccess, RevokePlan, RevokeReport};

use super::*;

/// State file of the revoke this device started and did not finish
/// (design 8).
const PROGRESS: &str = "revoke-in-progress";

/// State file of the device key pinned per device id for reading
/// revocation records.
const PINS: &str = "revocation-keys";

/// Most device keys pinned.
const MAX_PINS: usize = 1024;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
struct Progress {
    target: u64,
    name: String,
    at: u64,
    /// The revoke's reason ([`Reason`]).
    reason: u8,
    /// The target's access to the vault's own mailbox is gone, or there
    /// was none (no cloud server).
    own_removed: bool,
    /// Shared collections whose access was replaced.
    replaced: Vec<[u8; 16]>,
    /// The vault key was rotated.
    rotated: bool,
    /// Owned shared collections whose key was rotated.
    rekeyed: Vec<[u8; 16]>,
    /// Items were marked as exposed.
    marked: bool,
    /// The server's admin key was replaced (step 9).
    admin_replaced: bool,
}

/// The state's word for the device list.
pub(super) fn state_word(s: State) -> &'static str {
    match s {
        State::Active => "active",
        State::Kept => "kept",
        State::RevokedUnsettled => "revoked, not settled",
        State::SettledRevoked => "revoked",
        State::Disputed => "disputed",
    }
}

impl Daemon {
    fn progress(&self) -> Option<Progress> {
        postcard::from_bytes(&self.store.read_state(PROGRESS)?).ok()
    }

    fn put_progress(&self, p: &Progress) -> R<()> {
        let b = postcard::to_allocvec(p).map_err(|e| e.to_string())?;
        self.store
            .write_state(PROGRESS, &b)
            .map_err(|e| format!("could not record the revoke's progress: {e}"))
    }

    /// Every valid registry record, and every revocation and decision that
    /// verifies under its signer's pinned device key.
    ///
    /// Keys are pinned per device id the first time this device reads a
    /// record for it (state file `revocation-keys`); this device's own id
    /// always uses its own key. A record whose signer's registry entry now
    /// holds another key is refused: someone with the vault key cannot file
    /// their own key under another device's id and sign in its name. A key
    /// that a revocation names (`target_fp`) signs only under its target's
    /// id. Everything is verified before anything is capped, and the cap is
    /// per signer ([`revocation::MAX_PER_SIGNER`]): a signer over it is not
    /// read at all, and the devices its records name are never active.
    pub(super) fn revocation_records(&self) -> R<(Vec<DeviceRecord>, Ledger)> {
        let v = self.vault.as_ref().ok_or("vault is locked")?;
        let records: Vec<DeviceRecord> = v
            .settings_with_prefix(registry::SETTING_PREFIX)
            .filter(|(n, _)| registry::name_shape_ok(n))
            .filter_map(|(n, b)| DeviceRecord::open(n, b).ok())
            .collect();
        let mut pins = self.revocation_pins();
        let before = pins.len();
        for r in &records {
            if r.device_id != self.device && pins.len() < MAX_PINS {
                pins.entry(r.device_id)
                    .or_insert_with(|| r.device_pub.clone());
            }
        }
        if pins.len() != before {
            let b = postcard::to_allocvec(&pins).map_err(|e| e.to_string())?;
            self.store
                .write_state(PINS, &b)
                .map_err(|e| format!("could not keep the device keys: {e}"))?;
        }
        let mine = self.device_key.as_ref().map(|d| d.key.public());
        let key = |id: u64| {
            if id == self.device {
                mine.as_ref()
            } else {
                pins.get(&id)
            }
        };
        let mut by_signer: BTreeMap<u64, Vec<(&str, &[u8])>> = BTreeMap::new();
        for prefix in [revocation::REVOKED_PREFIX, revocation::DECISION_PREFIX] {
            for (n, b) in v.settings_with_prefix(prefix) {
                if let Some((_, _, signer)) = revocation::parse_name(n) {
                    by_signer.entry(signer).or_default().push((n, b));
                }
            }
        }
        let mut l = Ledger::default();
        for (signer, recs) in by_signer {
            if recs.len() > revocation::MAX_PER_SIGNER {
                let named = recs
                    .iter()
                    .filter_map(|(n, _)| revocation::parse_name(n).map(|(_, t, _)| t))
                    .collect();
                l.flooded.insert(signer, named);
                continue;
            }
            let Some(k) = key(signer) else { continue };
            for (n, b) in recs {
                match revocation::parse_name(n) {
                    Some((revocation::Kind::Revocation, ..)) => {
                        if let Ok(r) = DeviceRevocation::open(n, b, k) {
                            l.revocations.push(r);
                        }
                    }
                    Some((revocation::Kind::Decision, ..)) => {
                        if let Ok(d) = DeviceDecision::open(n, b, k) {
                            l.decisions.push(d);
                        }
                    }
                    None => {}
                }
            }
        }
        // A key named as some device's is that device's only.
        let named: Vec<([u8; 32], u64)> = l
            .revocations
            .iter()
            .map(|r| (r.target_fp, r.target))
            .collect();
        let fp_of = |id: u64| key(id).map(|k| k.fingerprint());
        let foreign = |signer: u64| {
            fp_of(signer).is_some_and(|fp| named.iter().any(|(f, t)| *f == fp && *t != signer))
        };
        l.revocations.retain(|r| !foreign(r.revoker));
        l.decisions.retain(|d| !foreign(d.decider));
        // Only the records read under a pinned key count: a registry entry
        // whose key is not the pinned one is left out of the list too.
        let records = records
            .into_iter()
            .filter(|r| key(r.device_id) == Some(&r.device_pub))
            .collect();
        Ok((records, l))
    }

    fn revocation_pins(&self) -> BTreeMap<u64, DevicePublic> {
        self.store
            .read_state(PINS)
            .and_then(|b| postcard::from_bytes(&b).ok())
            .unwrap_or_default()
    }

    /// The device a revoke in progress is about.
    pub(super) fn progress_target(&self) -> Option<u64> {
        self.progress().map(|p| p.target)
    }

    /// A note for the device list about a revoke of `id` this device
    /// started and did not finish.
    pub(super) fn revoke_note(&self, id: u64) -> Option<String> {
        let p = self.progress().filter(|p| p.target == id)?;
        let step = if !p.own_removed {
            "server access not yet removed"
        } else if !p.rotated {
            "the vault key is not rotated yet"
        } else if !self.joined().iter().all(|j| p.replaced.contains(&j.id)) {
            "shared collection access not yet replaced"
        } else if !p.admin_replaced {
            "the server's admin key is not replaced yet"
        } else {
            "items not yet marked"
        };
        Some(format!(
            "revoke not finished: {step}; run the revoke again (or `--abandon` it)"
        ))
    }

    /// Design 4.2 step 1: the credentials in `keep` must open their slots
    /// and prove the password and a second factor. Failures count towards
    /// the unlock rate limit. Returns the credentials, in order.
    fn prove_strong(&mut self, keep: &[(SlotId, UnlockMethod)]) -> R<(Vec<(SlotId, Cred)>, Auth)> {
        if let Some(t) = self.next_attempt
            && Instant::now() < t
        {
            return Err(format!(
                "too many failed attempts; try again in {} s",
                (t - Instant::now()).as_secs() + 1
            ));
        }
        let metas: Vec<KeyslotMeta> = self.vault()?.slots().cloned().collect();
        let mut creds = Vec::with_capacity(keep.len());
        let (mut password, mut hardware, mut recovery) = (false, false, false);
        for (i, (id, method)) in keep.iter().enumerate() {
            if keep[..i].iter().any(|(x, _)| x == id) {
                return Err("a slot is listed twice".into());
            }
            if matches!(method, UnlockMethod::Hello) {
                return Err(format!(
                    "{} cannot prove a revoke; use your password and a second factor",
                    vault_hw::PRESENCE_NAME
                ));
            }
            let meta = metas.iter().find(|m| &m.id == id).ok_or("no such slot")?;
            if meta.factor.is_old_windows_tpm() {
                return Err(vault_hw::OLD_WIN_TPM_NOT_KEPT.into());
            }
            let cred = self.credential(&meta.factor, method)?;
            match self.vault()?.check_slot(id, &cred.as_unlock()) {
                Ok(()) => {}
                Err(vault_core::Error::WrongFactor) => {
                    self.failures += 1;
                    if self.failures > FREE_ATTEMPTS {
                        let wait = Duration::from_secs(1 << (self.failures - FREE_ATTEMPTS).min(9))
                            .min(MAX_BACKOFF);
                        self.next_attempt = Some(Instant::now() + wait);
                    }
                    return Err("wrong password or factor".into());
                }
                Err(err) => return Err(e(err)),
            }
            password |= meta.factor.is_daily_use();
            match &meta.factor {
                Factor::PasswordFido2 { .. } => hardware = true,
                Factor::PasswordTpm { has_pin: true, .. } => hardware = true,
                Factor::Recovery => recovery = true,
                _ => {}
            }
            creds.push((*id, cred));
        }
        self.failures = 0;
        self.next_attempt = None;
        if !password {
            return Err("revoking a device needs your password: keep a password slot".into());
        }
        if hardware {
            Ok((creds, Auth::Hardware))
        } else if recovery {
            Ok((creds, Auth::RecoveryCode))
        } else {
            Err(
                "revoking a device needs your password and a second factor: keep a security key \
                 or phone passkey slot, a TPM slot with a PIN, or the recovery code (typed now). \
                 The check of a safety code with a third device, for vaults with no second \
                 factor, is not built yet"
                    .into(),
            )
        }
    }

    /// The registry record of `target`, read under its pinned key.
    fn revoke_target(&self, records: &[DeviceRecord], target: u64) -> R<DeviceRecord> {
        if let Some(t) = records.iter().find(|r| r.device_id == target) {
            return Ok(t.clone());
        }
        let filed = self
            .vault
            .as_ref()
            .and_then(|v| v.setting(&registry::setting_name(target)))
            .is_some();
        Err(if filed {
            "that device's registry entry now holds another key than the one this device first \
             saw for it, so records signed with it are not accepted here; re-trusting a changed \
             device key is not built yet"
                .into()
        } else {
            "no device with that id in the registry (`vault devices` lists them)".into()
        })
    }

    /// Why no epoch is left for records about `about`.
    fn high_epoch(a: &Analysis, about: &[u64]) -> String {
        let ids: Vec<String> = a
            .high_signers(about)
            .iter()
            .map(|s| format!("{s:016x}"))
            .collect();
        format!(
            "a record signed by {} has the highest possible epoch: decide to revoke that device \
             too (`vault devices resolve`), or revoke it first",
            ids.join(", ")
        )
    }

    fn disputed_plan(target: u64, name: String) -> Response {
        Response::RevokePlan(RevokePlan {
            device: target,
            name,
            disputed: true,
            cloud_device: None,
            own_removed: false,
            collections: Vec::new(),
            keep_cloud: Vec::new(),
            admin_replaced: false,
            ticket: [0; 32],
        })
    }

    /// Whether every step of `p` is done; the cloud admin key counts as
    /// done when the vault has no cloud server.
    fn revoke_complete(&self, p: &Progress) -> bool {
        let no_cloud = self
            .vault
            .as_ref()
            .is_some_and(|v| v.setting(CLOUD_SETTING).is_none());
        p.rotated
            && p.marked
            && p.own_removed
            && (p.admin_replaced || no_cloud)
            && self.joined().iter().all(|j| p.replaced.contains(&j.id))
    }

    /// `Request::DeviceRevoke`: steps 1 and 2, and the plan for step 3.
    pub(super) fn device_revoke(
        &mut self,
        target: u64,
        keep: &[(SlotId, UnlockMethod)],
        reason: u8,
    ) -> R<Response> {
        let reason = match Reason::from_u8(reason) {
            Ok(r) if r != Reason::Dispute => r,
            _ => return Err("the reason is 1 (lost or stolen), 2 (retired) or 3 (other)".into()),
        };
        let me = self.device;
        if target == me {
            return Err(
                "that is this device: a device cannot revoke itself. Revoke it from \
                        another device, or turn cloud sync off and delete this device's data"
                    .into(),
            );
        }
        let my_pub = self
            .device_key
            .as_ref()
            .map(|d| d.key.public())
            .ok_or("this device has no device key yet; lock and unlock again")?;
        let (records, _) = self.revocation_records()?;
        if !records
            .iter()
            .any(|r| r.device_id == me && r.device_pub == my_pub)
        {
            return Err(
                "this device's registry entry is missing, so other devices could not \
                        check its revocation; lock and unlock again"
                    .into(),
            );
        }
        self.revoke_target(&records, target)?;
        if let Some(p) = self.progress()
            && p.target != target
        {
            return Err(format!(
                "the revoke of {} ({:016x}) is not finished; run it again first, or give it up \
                 with `vault devices revoke --abandon`",
                p.name, p.target
            ));
        }
        let (_creds, auth) = self.prove_strong(keep)?;
        // Read again: proving may have taken a while (a security key touch)
        // and a sync may have brought records in.
        let (records, ledger) = self.revocation_records()?;
        let t = self.revoke_target(&records, target)?;
        let a = ledger.analyze();
        // A device named by a live revocation answers with a dispute record
        // (step 2); one revoked and settled cannot revoke at all.
        let contested = a.contests(me, target);
        if a.state(me).is_revoked() && !contested {
            return Err("this device was itself revoked; it cannot revoke others".into());
        }
        let progress = self.progress().filter(|p| p.target == target);
        // Done: this device's revoke decision is the newest about the
        // target, and it holds, or this device's revoke of it is under way
        // (so records the target wrote since cannot stop it, 4.5).
        let done = a.on_top(target, me, Verdict::Revoke)
            && (a.holds(target) == Some(Verdict::Revoke) || progress.is_some());
        let mut progress = progress;
        if !done {
            let epoch = a
                .fresh_epoch(&[target])
                .ok_or_else(|| Self::high_epoch(&a, &[target]))?;
            let now = now();
            let rev = DeviceRevocation {
                target,
                target_fp: t.device_pub.fingerprint(),
                target_standby_fp: t.standby_pub.fingerprint(),
                revoker: me,
                epoch,
                at: now,
                reason: if contested { Reason::Dispute } else { reason },
                auth,
            };
            let key = &self.device_key.as_ref().ok_or("locked")?.key;
            let rev_value = rev.sign(key).map_err(e)?;
            let mut settles = vec![(me, epoch)];
            settles.extend(a.unsettled_of(target).into_iter().filter(|(r, _)| *r != me));
            settles.truncate(revocation::MAX_SETTLES);
            let dec = DeviceDecision {
                target,
                verdict: Verdict::Revoke,
                epoch,
                settles,
                decider: me,
                at: now,
                auth,
            };
            let dec_value = (!contested).then(|| dec.sign(key)).transpose().map_err(e)?;
            if !contested && progress.is_none() {
                // Design 8: the note is written before the records, so a
                // crash in between still leaves the revoke to finish.
                let p = Progress {
                    target,
                    name: t.name.clone(),
                    at: now,
                    reason: reason as u8,
                    own_removed: false,
                    replaced: Vec::new(),
                    rotated: false,
                    rekeyed: Vec::new(),
                    marked: false,
                    admin_replaced: false,
                };
                self.put_progress(&p)?;
                progress = Some(p);
            }
            let _ = self.store.snapshot("revoke-device");
            let mut after = ledger.clone();
            after
                .revocations
                .retain(|r| !(r.target == target && r.revoker == me));
            after.revocations.push(rev.clone());
            if !contested {
                after
                    .decisions
                    .retain(|d| !(d.target == target && d.decider == me));
                after.decisions.push(dec.clone());
            }
            let v = self.vault()?;
            v.set_setting(&rev.setting_name(), Some(&rev_value))
                .map_err(e)?;
            if let Some(d) = &dec_value {
                v.set_setting(&dec.setting_name(), Some(d)).map_err(e)?;
            }
            for name in after.prunable() {
                v.set_setting(&name, None).map_err(e)?;
            }
            self.save()?;
            if contested {
                // Design 4.2 step 2: nothing is rotated; the dispute flow
                // takes over.
                return Ok(Self::disputed_plan(target, t.name));
            }
        } else if progress.is_none() && a.state(target) == State::Disputed {
            return Ok(Self::disputed_plan(target, t.name));
        }
        let p = match progress {
            Some(p) => p,
            None => {
                let p = Progress {
                    target,
                    name: t.name.clone(),
                    at: now(),
                    reason: reason as u8,
                    own_removed: false,
                    replaced: Vec::new(),
                    rotated: false,
                    rekeyed: Vec::new(),
                    marked: false,
                    admin_replaced: false,
                };
                self.put_progress(&p)?;
                p
            }
        };
        let mut ticket = [0u8; 32];
        OsRandom.fill(&mut ticket).map_err(e)?;
        self.revoke_ticket = Some((target, ticket));

        let (_, cloud_device) = registry::owned_claims(target, &records);
        // Step 3: every access on the vault's own mailbox goes but those a
        // device that is not revoked claims.
        let mut keep_cloud: Vec<String> = records
            .iter()
            .filter(|r| r.device_id != target && !a.state(r.device_id).is_revoked())
            .filter_map(|r| r.cloud_device.clone())
            .chain(self.my_cloud_id())
            .collect();
        keep_cloud.sort_unstable();
        keep_cloud.dedup();
        let my_fp = self.identity().map(|(i, _)| i.public().fingerprint());
        let mut collections = Vec::new();
        if let Some(fp) = my_fp {
            for j in self.joined() {
                if p.replaced.contains(&j.id) {
                    continue;
                }
                let owner = j.owner == fp;
                let members = if owner {
                    self.shared
                        .open
                        .get(&j.id)
                        .and_then(|o| o.vault.as_ref())
                        .and_then(|v| v.collection().ok())
                        .map(|c| {
                            c.members
                                .iter()
                                .map(|m| vault_ipc::member_access_name(&m.identity.fingerprint()))
                                .collect()
                        })
                        .unwrap_or_default()
                } else {
                    Vec::new()
                };
                collections.push(RevokeAccess {
                    id: j.id,
                    name: j.name.clone(),
                    owner,
                    access: j.device.clone(),
                    access_name: vault_ipc::member_access_name(&fp),
                    members,
                });
            }
        }
        Ok(Response::RevokePlan(RevokePlan {
            device: target,
            name: t.name,
            disputed: false,
            cloud_device,
            own_removed: p.own_removed,
            collections,
            keep_cloud,
            admin_replaced: p.admin_replaced,
            ticket,
        }))
    }

    /// `Request::DeviceRevokeServer`: record step 3 (and step 9), for the
    /// revoke whose ticket the caller holds.
    pub(super) fn device_revoke_server(
        &mut self,
        target: u64,
        ticket: &[u8; 32],
        own_removed: bool,
        stored: Vec<([u8; 16], CloudDevice)>,
        replaced: &[[u8; 16]],
        admin_replaced: bool,
    ) -> R<Response> {
        use subtle::ConstantTimeEq;
        self.vault()?;
        let ok = self
            .revoke_ticket
            .is_some_and(|(t, k)| t == target && bool::from(k.ct_eq(ticket)));
        if !ok {
            return Err(
                "this revoke was not authenticated since the vault was unlocked: run it again"
                    .into(),
            );
        }
        let mut p = self
            .progress()
            .filter(|p| p.target == target)
            .ok_or("no revoke of that device is in progress")?;
        let mut list = self.joined();
        for (id, access) in &stored {
            check_device(access)?;
            let j = list
                .iter_mut()
                .find(|j| &j.id == id)
                .ok_or("no such shared collection")?;
            // Only a new access to the same mailbox: this request must not
            // be a way to point a collection somewhere else.
            if j.device.server != access.server || j.device.mailbox != access.mailbox {
                return Err("the new access is for another server or mailbox".into());
            }
            j.device = access.clone();
        }
        if !stored.is_empty() {
            self.set_joined(&list)?;
            if let Some((me, _)) = self.identity() {
                self.shared.load(list.clone(), &me);
            }
        }
        p.own_removed |= own_removed;
        p.admin_replaced |= admin_replaced;
        for id in replaced {
            if !list.iter().any(|j| &j.id == id) {
                return Err("no such shared collection".into());
            }
            if !p.replaced.contains(id) {
                p.replaced.push(*id);
            }
        }
        // The admin key is replaced after the rest (step 9 follows step 4):
        // only that report can end the revoke here; otherwise
        // `DeviceRevokeFinish` does.
        if admin_replaced && self.revoke_complete(&p) {
            self.store.remove_state(PROGRESS);
            self.revoke_ticket = None;
        } else {
            self.put_progress(&p)?;
        }
        Ok(Response::Ok)
    }

    /// `Request::DeviceRevokeAbandon`.
    pub(super) fn device_revoke_abandon(&mut self, target: u64) -> R<Response> {
        self.vault()?;
        self.progress()
            .filter(|p| p.target == target)
            .ok_or("no revoke of that device is in progress")?;
        self.store.remove_state(PROGRESS);
        self.revoke_ticket = None;
        Ok(Response::Ok)
    }

    /// `Request::DeviceResolve`: design 4.5, resolving.
    pub(super) fn device_resolve(
        &mut self,
        decisions: &[(u64, bool)],
        keep: &[(SlotId, UnlockMethod)],
    ) -> R<Response> {
        let me = self.device;
        if decisions.is_empty() || decisions.len() > revocation::MAX_SETTLES {
            return Err("decide about 1 to 64 devices".into());
        }
        for (i, (t, _)) in decisions.iter().enumerate() {
            if *t == me {
                return Err(
                    "this device cannot decide about itself: resolve from another device".into(),
                );
            }
            if decisions[..i].iter().any(|(x, _)| x == t) {
                return Err("a device is listed twice".into());
            }
        }
        if self.device_key.is_none() {
            return Err("this device has no device key yet; lock and unlock again".into());
        }
        let (_creds, auth) = self.prove_strong(keep)?;
        let (_, ledger) = self.revocation_records()?;
        let a = ledger.analyze();
        if a.state(me).is_revoked() {
            return Err("this device was itself revoked; resolve from another device".into());
        }
        for (t, _) in decisions {
            if a.state(*t) != State::Disputed {
                return Err(format!("{t:016x} is not in a dispute"));
            }
        }
        let revoked: Vec<u64> = decisions
            .iter()
            .filter(|(_, k)| !k)
            .map(|(t, _)| *t)
            .collect();
        let epoch = a
            .fresh_epoch(&revoked)
            .ok_or_else(|| Self::high_epoch(&a, &revoked))?;
        let now = now();
        let key = &self.device_key.as_ref().ok_or("locked")?.key;
        let mut out = Vec::new();
        let mut after = ledger.clone();
        for (t, k) in decisions {
            let mut settles = a.records_about(*t);
            settles.sort_unstable();
            settles.dedup();
            if settles.len() > revocation::MAX_SETTLES {
                return Err(format!(
                    "too many records about {t:016x} to settle in one decision"
                ));
            }
            let d = DeviceDecision {
                target: *t,
                verdict: if *k { Verdict::Keep } else { Verdict::Revoke },
                epoch,
                settles,
                decider: me,
                at: now,
                auth,
            };
            out.push((d.setting_name(), d.sign(key).map_err(e)?));
            after
                .decisions
                .retain(|x| !(x.target == *t && x.decider == me));
            after.decisions.push(d);
        }
        let _ = self.store.snapshot("resolve-dispute");
        let v = self.vault()?;
        for (n, b) in &out {
            v.set_setting(n, Some(b)).map_err(e)?;
        }
        for name in after.prunable() {
            v.set_setting(&name, None).map_err(e)?;
        }
        self.save()?;
        Ok(Response::Ok)
    }

    /// `Request::DeviceRevokeFinish`: steps 4 to 11.
    pub(super) fn device_revoke_finish(
        &mut self,
        target: u64,
        keep: &[(SlotId, UnlockMethod)],
    ) -> R<Response> {
        let rng = &mut OsRandom;
        self.vault()?;
        let mut p = self
            .progress()
            .filter(|p| p.target == target)
            .ok_or("no revoke of that device is in progress; start it with DeviceRevoke")?;
        let (records, ledger) = self.revocation_records()?;
        let a = ledger.analyze();
        if a.state(self.device).is_revoked() {
            return Err("this device was itself revoked; it cannot revoke others".into());
        }
        // Records the target wrote once this revoke was under way do not
        // stop it: this device's decision is still the newest.
        match a.state(target) {
            State::SettledRevoked | State::RevokedUnsettled => {}
            State::Disputed if a.on_top(target, self.device, Verdict::Revoke) => {}
            State::Disputed => {
                return Err(
                    "revocations conflict: nothing is rotated until the dispute is resolved \
                     (`vault devices resolve`)"
                        .into(),
                );
            }
            State::Kept => {
                return Err(
                    "a newer decision keeps that device: run the revoke again to revoke it".into(),
                );
            }
            State::Active => return Err("that device is not revoked".into()),
        }
        let (creds, _) = self.prove_strong(keep)?;
        let mut not_done = Vec::new();
        let mut removed = Vec::new();

        // Step 4: the vault key. Slots the target lists as its own are
        // removed with every other slot not kept; a slot this device has just
        // opened is not the target's, whatever its record says (a record is
        // its signer's word only), so it is kept and the claim reported.
        if !p.rotated {
            let (claimed, _) = registry::owned_claims(target, &records);
            for (id, _) in &creds {
                if claimed.contains(id) {
                    not_done.push(format!(
                        "{} lists slot {} as its own, but this device opened it just now, so it \
                         was kept",
                        p.name,
                        hex_id(id)
                    ));
                }
            }
            let pairs: Vec<(SlotId, Unlock<'_>)> =
                creds.iter().map(|(id, c)| (*id, c.as_unlock())).collect();
            let v = self.vault.as_mut().ok_or("vault is locked")?;
            removed = v.revoke(rng, &pairs).map_err(e)?;
            drop(pairs);
            self.save()?;
            p.rotated = true;
            self.put_progress(&p)?;
        }
        if p.reason == Reason::Lost as u8 {
            let metas: Vec<KeyslotMeta> = self.vault()?.slots().cloned().collect();
            let password_only = creds.iter().any(|(id, _)| {
                metas
                    .iter()
                    .any(|m| &m.id == id && matches!(m.factor, Factor::PasswordOnly))
            });
            if password_only {
                not_done.push(format!(
                    "your password-only slot was kept: {} may know the password, and with it \
                     can open any copy of the vault it gets hold of. Change the password now \
                     (`vault passwd`); changing it as part of the revoke is not built yet",
                    p.name
                ));
            }
        }
        drop(creds);

        // Step 6: owned shared collections get a new key. Step 7 (the
        // sharing identity) is not built: say so.
        let mut collections_rotated = Vec::new();
        if let Some((me, _)) = self.identity() {
            let fp = me.public().fingerprint();
            for j in self.joined() {
                if j.owner != fp || p.rekeyed.contains(&j.id) {
                    continue;
                }
                let r = self
                    .shared
                    .vault_mut(&j.id)
                    .and_then(|v| v.rotate_collection_key(rng, &me).map_err(e));
                match r {
                    Ok(()) => {
                        self.save_at(Some(j.id))?;
                        p.rekeyed.push(j.id);
                        self.put_progress(&p)?;
                        collections_rotated.push(j.name.clone());
                    }
                    Err(m) => not_done.push(format!(
                        "shared collection {}: the key was not rotated: {m}",
                        j.name
                    )),
                }
            }
            not_done.push(format!(
                "your sharing identity was not replaced (identity succession is not built yet): \
                 {} still holds it, so re-keying a shared collection does not stop it opening \
                 copies of the collection that it gets hold of",
                p.name
            ));
            for j in self.joined() {
                if !p.replaced.contains(&j.id) {
                    not_done.push(format!(
                        "shared collection {}: your server access was not replaced, so {} can \
                         still reach it on the server",
                        j.name, p.name
                    ));
                }
            }
        }

        // Step 10: every item of the own vault is marked as exposed.
        let mut items_marked = 0u32;
        if !p.marked {
            let v = self.vault.as_mut().ok_or("vault is locked")?;
            let ids: Vec<ItemId> = v.item_ids().copied().collect();
            for id in ids {
                let bytes = v.get_item(&id).map_err(e)?;
                if is_system_record(&bytes) {
                    continue;
                }
                let Ok(mut it) = ItemData::from_bytes(&bytes) else {
                    continue;
                };
                if it.mark_exposed(target, p.at) {
                    v.put_item(rng, &id, &it.to_bytes()).map_err(e)?;
                    items_marked += 1;
                }
            }
            // Step 11: written, and synced through the folder or the
            // `vault-sync` helper.
            self.save()?;
            p.marked = true;
            self.put_progress(&p)?;
        }
        let cloud = self.vault()?.setting(CLOUD_SETTING).is_some();
        if !cloud {
            not_done.push(format!(
                "cloud sync is off, so there was no server access to remove: if {} can still \
                 reach the sync folder, it can read the copies there",
                p.name
            ));
        } else if !p.own_removed {
            not_done.push(format!(
                "{}'s access to the vault on the server was not removed",
                p.name
            ));
        }
        if cloud && !p.admin_replaced {
            not_done.push("the server's admin key is not replaced yet".into());
        }
        not_done.push(
            "no revocation notice was sent (signals are not built yet): other devices see the \
             revocation when they next sync"
                .into(),
        );

        let unfinished = !self.revoke_complete(&p);
        if unfinished {
            not_done.push(
                "the revoke is not finished: run it again when the server can be reached, or \
                 give it up with `vault devices revoke --abandon`"
                    .into(),
            );
        } else {
            self.store.remove_state(PROGRESS);
            self.revoke_ticket = None;
        }
        Ok(Response::DeviceRevoked(RevokeReport {
            device: target,
            name: p.name,
            removed,
            collections_rotated,
            items_marked,
            not_done,
            unfinished,
        }))
    }
}
