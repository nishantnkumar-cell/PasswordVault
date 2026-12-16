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
use vault_core::revocation::{
    self, Auth, DeviceDecision, DeviceRevocation, Ledger, Reason, State, Verdict,
};
use vault_ipc::{RevokeAccess, RevokePlan, RevokeReport};

use super::*;

/// State file of the revoke this device started and did not finish
/// (design 8).
const PROGRESS: &str = "revoke-in-progress";

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
struct Progress {
    target: u64,
    name: String,
    at: u64,
    /// The target's access to the vault's own mailbox is gone.
    own_removed: bool,
    /// Shared collections whose access was replaced.
    replaced: Vec<[u8; 16]>,
    /// The vault key was rotated.
    rotated: bool,
    /// Owned shared collections whose key was rotated.
    rekeyed: Vec<[u8; 16]>,
    /// Items were marked as exposed.
    marked: bool,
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
    /// verifies under the device key of the record of the device that
    /// signed it. Records of a signer with no registry record are left out:
    /// nothing can check them.
    pub(super) fn revocation_records(&self) -> R<(Vec<DeviceRecord>, Ledger)> {
        let v = self.vault.as_ref().ok_or("vault is locked")?;
        let records: Vec<DeviceRecord> = v
            .settings_with_prefix(registry::SETTING_PREFIX)
            .filter(|(n, _)| registry::name_shape_ok(n))
            .take(revocation::MAX_RECORDS)
            .filter_map(|(n, b)| DeviceRecord::open(n, b).ok())
            .collect();
        let key = |id: u64| {
            records
                .iter()
                .find(|r| r.device_id == id)
                .map(|r| &r.device_pub)
        };
        let mut l = Ledger::default();
        for prefix in [revocation::REVOKED_PREFIX, revocation::DECISION_PREFIX] {
            for (n, b) in v.settings_with_prefix(prefix).take(revocation::MAX_RECORDS) {
                let Some((kind, _, signer)) = revocation::parse_name(n) else {
                    continue;
                };
                let Some(k) = key(signer) else { continue };
                match kind {
                    revocation::Kind::Revocation => {
                        if let Ok(r) = DeviceRevocation::open(n, b, k) {
                            l.revocations.push(r);
                        }
                    }
                    revocation::Kind::Decision => {
                        if let Ok(d) = DeviceDecision::open(n, b, k) {
                            l.decisions.push(d);
                        }
                    }
                }
            }
        }
        Ok((records, l))
    }

    /// The device a revoke in progress is about.
    pub(super) fn progress_target(&self) -> Option<u64> {
        self.progress().map(|p| p.target)
    }

    /// A note for the device list about a revoke of `id` this device
    /// started and did not finish.
    pub(super) fn revoke_note(&self, id: u64) -> Option<String> {
        let p = self.progress().filter(|p| p.target == id)?;
        Some(if !p.own_removed {
            "revoke not finished: server access not yet removed; run the revoke again".into()
        } else if !p.rotated {
            "revoke not finished: the vault key is not rotated yet; run the revoke again".into()
        } else {
            "revoke not finished: shared collection access not yet replaced; run the revoke again"
                .into()
        })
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
        let t = records
            .iter()
            .find(|r| r.device_id == target)
            .cloned()
            .ok_or("no device with that id in the registry (`vault devices` lists them)")?;
        let progress = self.progress();
        if let Some(p) = &progress
            && p.target != target
        {
            return Err(format!(
                "the revoke of {} ({:016x}) is not finished; run it again first",
                p.name, p.target
            ));
        }
        let (_creds, auth) = self.prove_strong(keep)?;
        // Read again: proving may have taken a while (a security key touch)
        // and a sync may have brought records in.
        let (records, ledger) = self.revocation_records()?;
        // A device the target revoked answers with a dispute record (step
        // 2); one revoked by anyone else cannot revoke at all.
        if ledger.state(me).is_revoked() && !ledger.contests(me, target) {
            return Err("this device was itself revoked; it cannot revoke others".into());
        }
        let done = ledger
            .revocations
            .iter()
            .any(|r| r.target == target && r.revoker == me && r.reason != Reason::Dispute)
            && ledger
                .decisions
                .iter()
                .any(|d| d.target == target && d.decider == me && d.verdict == Verdict::Revoke);
        if !done {
            let epoch = ledger.next_epoch().ok_or(
                "a revocation record has the highest possible epoch; this needs resolving by hand",
            )?;
            let now = now();
            let contested = ledger.contests(me, target);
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
            settles.extend(
                ledger
                    .unsettled_of(target)
                    .into_iter()
                    .filter(|(r, _)| *r != me),
            );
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
                return Ok(Response::RevokePlan(RevokePlan {
                    device: target,
                    name: t.name,
                    disputed: true,
                    cloud_device: None,
                    own_removed: false,
                    collections: Vec::new(),
                }));
            }
        } else if ledger.state(target) == State::Disputed {
            return Ok(Response::RevokePlan(RevokePlan {
                device: target,
                name: t.name,
                disputed: true,
                cloud_device: None,
                own_removed: false,
                collections: Vec::new(),
            }));
        }
        let p = match progress {
            Some(p) => p,
            None => {
                let p = Progress {
                    target,
                    name: t.name.clone(),
                    at: now(),
                    own_removed: false,
                    replaced: Vec::new(),
                    rotated: false,
                    rekeyed: Vec::new(),
                    marked: false,
                };
                self.put_progress(&p)?;
                p
            }
        };
        let (_, cloud_device) = registry::owned_claims(target, &records);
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
        }))
    }

    /// `Request::DeviceRevokeServer`: record step 3.
    pub(super) fn device_revoke_server(
        &mut self,
        target: u64,
        own_removed: bool,
        stored: Vec<([u8; 16], CloudDevice)>,
        replaced: &[[u8; 16]],
    ) -> R<Response> {
        self.vault()?;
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
        for id in replaced {
            if !list.iter().any(|j| &j.id == id) {
                return Err("no such shared collection".into());
            }
            if !p.replaced.contains(id) {
                p.replaced.push(*id);
            }
        }
        self.put_progress(&p)?;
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
        match ledger.state(target) {
            State::SettledRevoked | State::RevokedUnsettled => {}
            State::Disputed => {
                return Err(
                    "revocations conflict: nothing is rotated until the dispute is \
                            resolved"
                        .into(),
                );
            }
            _ => return Err("that device is not revoked".into()),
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
                 {} still holds it, so it can open shared collection copies it gets hold of; \
                 its server access to them is removed",
                p.name
            ));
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
        not_done.push(
            "no revocation notice was sent (signals are not built yet): other devices see the \
             revocation when they next sync"
                .into(),
        );

        let joined: Vec<[u8; 16]> = self.joined().iter().map(|j| j.id).collect();
        let unfinished = !p.own_removed || joined.iter().any(|id| !p.replaced.contains(id));
        if unfinished {
            not_done.push(
                "the server part is not finished: run the revoke again when the server can be \
                 reached"
                    .into(),
            );
        } else {
            self.store.remove_state(PROGRESS);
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
