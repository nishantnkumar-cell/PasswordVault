//! Device revocations and decisions (docs/design/device-management.md 3.3,
//! 4.5): synced settings `device-revoked/<target>/<revoker>` and
//! `device-decision/<target>/<decider>`, each signed by the writing device's
//! key, and the one deterministic way every device turns them into each
//! device's state.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::Error;
use crate::device::{DeviceKey, DevicePublic};
use crate::format;
use crate::identity::SignContext;

/// Prefix of every revocation setting name.
pub const REVOKED_PREFIX: &str = "device-revoked/";
/// Prefix of every decision setting name.
pub const DECISION_PREFIX: &str = "device-decision/";
/// Highest epoch a record may carry; a record above it is refused. It
/// bounds nothing on its own (a device can still sign a record at exactly
/// this epoch): what stops such a record from blocking a revoke is that the
/// epoch of a revoke of device T is counted without T's own records
/// ([`Analysis::next_epoch`]), and that records a device signs after it was
/// revoked are ignored ([`Ledger::analyze`]).
pub const MAX_EPOCH: u64 = u32::MAX as u64;
/// Most `(revoker, epoch)` pairs a decision may settle.
pub const MAX_SETTLES: usize = 64;
/// Most records a reader verifies per signer; a signer with more is
/// flooding, its records are not read and every device they name is
/// treated as disputed (never as active).
pub const MAX_PER_SIGNER: usize = 256;

/// Records kept per target by [`Ledger::prunable`] (design 3.3).
pub const KEEP_PER_TARGET: usize = 4;

/// Targets [`Ledger::prunable`] tries per call; the rest wait for the next
/// write, so that pruning stays cheap however many records there are.
pub const PRUNE_TARGETS: usize = 32;

/// Why a device was revoked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Reason {
    /// Lost or stolen.
    Lost = 1,
    /// No longer used.
    Retired = 2,
    /// Anything else.
    Other = 3,
    /// Written instead of a revoke when the revoking device is itself named
    /// by a revocation (design 4.2 step 2): nothing is rotated.
    Dispute = 4,
}

impl Reason {
    /// From its byte.
    pub fn from_u8(b: u8) -> Result<Reason, Error> {
        Ok(match b {
            1 => Reason::Lost,
            2 => Reason::Retired,
            3 => Reason::Other,
            4 => Reason::Dispute,
            _ => return Err(Error::Malformed),
        })
    }
}

/// How the writing device authenticated the person (recorded for display:
/// other devices cannot check it, design 3.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Auth {
    /// Password and a hardware factor (FIDO2 key, TPM with PIN).
    Hardware = 1,
    /// Password and the recovery code.
    RecoveryCode = 2,
    /// Password and a safety-code comparison with a third device.
    SafetyCode = 3,
}

impl Auth {
    fn from_u8(b: u8) -> Result<Auth, Error> {
        Ok(match b {
            1 => Auth::Hardware,
            2 => Auth::RecoveryCode,
            3 => Auth::SafetyCode,
            _ => return Err(Error::Malformed),
        })
    }
}

/// What a decision says about its target.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Verdict {
    /// The device stays.
    Keep = 1,
    /// The device is revoked.
    Revoke = 2,
}

/// A request to revoke `target`, written by `revoker`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceRevocation {
    /// The revoked device.
    pub target: u64,
    /// Its device key's fingerprint.
    pub target_fp: [u8; 32],
    /// Its standby key's fingerprint.
    pub target_standby_fp: [u8; 32],
    /// The device that wrote this.
    pub revoker: u64,
    /// Higher than every record seen when it was written.
    pub epoch: u64,
    /// When (seconds since the Unix epoch).
    pub at: u64,
    /// Why.
    pub reason: Reason,
    /// How the person proved it was them.
    pub auth: Auth,
}

/// A decision that settles revocations of `target`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceDecision {
    /// The device decided about.
    pub target: u64,
    /// Keep or revoke.
    pub verdict: Verdict,
    /// Higher than every record it settles.
    pub epoch: u64,
    /// `(revoker, epoch)` of the revocation records it answers.
    pub settles: Vec<(u64, u64)>,
    /// The device that wrote this.
    pub decider: u64,
    /// When.
    pub at: u64,
    /// How the person proved it was them.
    pub auth: Auth,
}

#[derive(Serialize, Deserialize)]
struct RevocationV1 {
    version: u8,
    target: u64,
    target_fp: [u8; 32],
    target_standby_fp: [u8; 32],
    revoker: u64,
    epoch: u64,
    at: u64,
    reason: u8,
    auth: u8,
}

#[derive(Serialize, Deserialize)]
struct DecisionV1 {
    version: u8,
    target: u64,
    state: u8,
    epoch: u64,
    settles: Vec<(u64, u64)>,
    decider: u64,
    at: u64,
    auth: u8,
}

#[derive(Serialize, Deserialize)]
struct Signed {
    record: Vec<u8>,
    sig: Vec<u8>,
}

/// Which kind of record a setting holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    /// `device-revoked/...`.
    Revocation,
    /// `device-decision/...`.
    Decision,
}

/// The setting name of `target`'s revocation by `revoker`.
pub fn revocation_name(target: u64, revoker: u64) -> String {
    format!("{REVOKED_PREFIX}{target:016x}/{revoker:016x}")
}

/// The setting name of `decider`'s decision about `target`.
pub fn decision_name(target: u64, decider: u64) -> String {
    format!("{DECISION_PREFIX}{target:016x}/{decider:016x}")
}

/// Split a setting name into its kind, target and signer, if it has the
/// shape of one (lower-case hex only, so each record has one name).
pub fn parse_name(name: &str) -> Option<(Kind, u64, u64)> {
    let (kind, rest) = if let Some(r) = name.strip_prefix(REVOKED_PREFIX) {
        (Kind::Revocation, r)
    } else {
        (Kind::Decision, name.strip_prefix(DECISION_PREFIX)?)
    };
    let (t, s) = rest.split_once('/')?;
    let hex = |h: &str| {
        (h.len() == 16
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
        .then(|| u64::from_str_radix(h, 16).ok())
        .flatten()
    };
    Some((kind, hex(t)?, hex(s)?))
}

fn sign(key: &DeviceKey, context: SignContext, record: Vec<u8>) -> Result<Vec<u8>, Error> {
    let sig = key.sign_for(context, &record)?;
    Ok(format::encode(&Signed { record, sig }))
}

fn open_signed(value: &[u8]) -> Result<Signed, Error> {
    format::decode_canonical(value)
}

impl DeviceRevocation {
    fn check(&self) -> Result<(), Error> {
        if self.target == self.revoker || self.epoch > MAX_EPOCH {
            return Err(Error::Malformed);
        }
        Ok(())
    }

    /// The setting this record is filed under.
    pub fn setting_name(&self) -> String {
        revocation_name(self.target, self.revoker)
    }

    /// Sign with the revoker's device key and encode as the setting value.
    pub fn sign(&self, key: &DeviceKey) -> Result<Vec<u8>, Error> {
        self.check()?;
        let record = format::encode(&RevocationV1 {
            version: 1,
            target: self.target,
            target_fp: self.target_fp,
            target_standby_fp: self.target_standby_fp,
            revoker: self.revoker,
            epoch: self.epoch,
            at: self.at,
            reason: self.reason as u8,
            auth: self.auth as u8,
        });
        sign(key, SignContext::DeviceRevoke, record)
    }

    /// Decode setting `name` and check it was signed by `revoker_key`, the
    /// device key of the revoker it names.
    pub fn open(
        name: &str,
        value: &[u8],
        revoker_key: &DevicePublic,
    ) -> Result<DeviceRevocation, Error> {
        let s = open_signed(value)?;
        let u: RevocationV1 = format::decode_canonical(&s.record)?;
        if u.version != 1 || name != revocation_name(u.target, u.revoker) {
            return Err(Error::Malformed);
        }
        let r = DeviceRevocation {
            target: u.target,
            target_fp: u.target_fp,
            target_standby_fp: u.target_standby_fp,
            revoker: u.revoker,
            epoch: u.epoch,
            at: u.at,
            reason: Reason::from_u8(u.reason)?,
            auth: Auth::from_u8(u.auth)?,
        };
        r.check()?;
        if !revoker_key.verify_for(SignContext::DeviceRevoke, &s.record, &s.sig) {
            return Err(Error::BadSignature);
        }
        Ok(r)
    }
}

impl DeviceDecision {
    fn check(&self) -> Result<(), Error> {
        if self.settles.len() > MAX_SETTLES || self.epoch > MAX_EPOCH {
            return Err(Error::Malformed);
        }
        Ok(())
    }

    /// The setting this record is filed under.
    pub fn setting_name(&self) -> String {
        decision_name(self.target, self.decider)
    }

    /// Sign with the decider's device key and encode as the setting value.
    pub fn sign(&self, key: &DeviceKey) -> Result<Vec<u8>, Error> {
        self.check()?;
        let record = format::encode(&DecisionV1 {
            version: 1,
            target: self.target,
            state: self.verdict as u8,
            epoch: self.epoch,
            settles: self.settles.clone(),
            decider: self.decider,
            at: self.at,
            auth: self.auth as u8,
        });
        sign(key, SignContext::DeviceDecision, record)
    }

    /// Decode setting `name` and check it was signed by `decider_key`.
    pub fn open(
        name: &str,
        value: &[u8],
        decider_key: &DevicePublic,
    ) -> Result<DeviceDecision, Error> {
        let s = open_signed(value)?;
        let u: DecisionV1 = format::decode_canonical(&s.record)?;
        if u.version != 1 || name != decision_name(u.target, u.decider) {
            return Err(Error::Malformed);
        }
        let d = DeviceDecision {
            target: u.target,
            verdict: match u.state {
                1 => Verdict::Keep,
                2 => Verdict::Revoke,
                _ => return Err(Error::Malformed),
            },
            epoch: u.epoch,
            settles: u.settles,
            decider: u.decider,
            at: u.at,
            auth: Auth::from_u8(u.auth)?,
        };
        d.check()?;
        if !decider_key.verify_for(SignContext::DeviceDecision, &s.record, &s.sig) {
            return Err(Error::BadSignature);
        }
        Ok(d)
    }
}

/// A device's state from the records (design 4.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    /// No record says anything about it.
    Active,
    /// A decision kept it.
    Kept,
    /// Revoked, but no decision has settled it yet: treated as revoked for
    /// keys, its panic locks still obeyed.
    RevokedUnsettled,
    /// Revoked and settled by a decision.
    SettledRevoked,
    /// In a mutual or cyclic revocation, a dispute record, decisions that
    /// disagree, or named by a signer whose records could not all be read:
    /// nothing automatic happens until the person resolves it.
    Disputed,
}

impl State {
    /// Whether keys must no longer reach the device.
    pub fn is_revoked(self) -> bool {
        matches!(self, State::RevokedUnsettled | State::SettledRevoked)
    }
}

/// Every verified revocation and decision, as read.
#[derive(Clone, Debug, Default)]
pub struct Ledger {
    /// Revocation records.
    pub revocations: Vec<DeviceRevocation>,
    /// Decision records.
    pub decisions: Vec<DeviceDecision>,
    /// Signers with more than [`MAX_PER_SIGNER`] records, none of which
    /// were read, with the devices their records' names mention (the
    /// signer too). Until a decision revokes the signer, each of these
    /// devices is disputed unless a decision settles it: never active.
    pub flooded: BTreeMap<u64, BTreeSet<u64>>,
}

/// The records taken in, indexed by device.
#[derive(Default)]
struct Index {
    revs: Vec<DeviceRevocation>,
    decs: Vec<DeviceDecision>,
    rev_of: BTreeMap<u64, Vec<usize>>,
    rev_by: BTreeMap<u64, Vec<usize>>,
    dec_of: BTreeMap<u64, Vec<usize>>,
}

impl Index {
    fn add_rev(&mut self, r: DeviceRevocation) {
        let i = self.revs.len();
        self.rev_of.entry(r.target).or_default().push(i);
        self.rev_by.entry(r.revoker).or_default().push(i);
        self.revs.push(r);
    }

    fn add_dec(&mut self, d: DeviceDecision) {
        let i = self.decs.len();
        self.dec_of.entry(d.target).or_default().push(i);
        self.decs.push(d);
    }

    fn of(&self, t: u64) -> impl Iterator<Item = &DeviceRevocation> {
        self.rev_of
            .get(&t)
            .into_iter()
            .flatten()
            .map(|&i| &self.revs[i])
    }

    fn by(&self, t: u64) -> impl Iterator<Item = &DeviceRevocation> {
        self.rev_by
            .get(&t)
            .into_iter()
            .flatten()
            .map(|&i| &self.revs[i])
    }

    /// The highest-epoch decisions about `t`, with their epoch.
    fn top(&self, t: u64) -> Option<(u64, Vec<&DeviceDecision>)> {
        let ds: Vec<&DeviceDecision> = self
            .dec_of
            .get(&t)?
            .iter()
            .map(|&i| &self.decs[i])
            .collect();
        let m = ds.iter().map(|d| d.epoch).max()?;
        Some((m, ds.into_iter().filter(|d| d.epoch == m).collect()))
    }

    /// What decides `t`, if a decision does: the highest-epoch decisions all
    /// agree, and no revocation of `t` or by `t` that they do not settle has
    /// the same or a higher epoch. (Design 4.5 step 1 says "higher"; a
    /// record at the same epoch that the decision does not list was written
    /// concurrently without seeing it, which the design treats as a
    /// dispute.)
    fn holds(&self, t: u64) -> Option<Verdict> {
        let (m, top) = self.top(t)?;
        let v = top[0].verdict;
        if top.iter().any(|d| d.verdict != v) {
            return None;
        }
        let undermined = self.of(t).chain(self.by(t)).any(|r| {
            r.epoch >= m
                && !top
                    .iter()
                    .any(|d| d.settles.contains(&(r.revoker, r.epoch)))
        });
        (!undermined).then_some(v)
    }

    fn disagree(&self, t: u64) -> bool {
        self.top(t)
            .is_some_and(|(_, top)| top.iter().any(|d| d.verdict != top[0].verdict))
    }
}

/// What the records add up to: computed once ([`Ledger::analyze`]), then
/// asked about each device.
pub struct Analysis {
    index: Index,
    holds: BTreeMap<u64, Verdict>,
    /// Devices named by a live revocation.
    live_targets: BTreeSet<u64>,
    settled: BTreeSet<(u64, u64, u64)>,
    tainted: BTreeSet<u64>,
    ignored: Vec<(Kind, u64, u64)>,
    /// `(signer, epoch)` of every record, ignored ones too.
    signed: BTreeSet<(u64, u64)>,
}

impl Ledger {
    /// Take the records in, oldest epoch first. A decision about its own
    /// decider is ignored, and so is every record a device signed at a
    /// higher epoch than the one at which a decision revoked it (as the
    /// records up to then stand): once revoked, a device cannot answer with
    /// records of its own, however high their epoch, until a later decision
    /// keeps it. Records at the same epoch were written without seeing each
    /// other and are all taken in.
    pub fn analyze(&self) -> Analysis {
        let mut epochs: Vec<u64> = self
            .revocations
            .iter()
            .map(|r| r.epoch)
            .chain(self.decisions.iter().map(|d| d.epoch))
            .collect();
        epochs.sort_unstable();
        epochs.dedup();
        let mut revs: BTreeMap<u64, Vec<&DeviceRevocation>> = BTreeMap::new();
        for r in &self.revocations {
            revs.entry(r.epoch).or_default().push(r);
        }
        let mut decs: BTreeMap<u64, Vec<&DeviceDecision>> = BTreeMap::new();
        let mut ignored = Vec::new();
        for d in &self.decisions {
            if d.decider == d.target {
                ignored.push((Kind::Decision, d.target, d.decider));
            } else {
                decs.entry(d.epoch).or_default().push(d);
            }
        }
        let mut index = Index::default();
        let mut revoked: BTreeSet<u64> = BTreeSet::new();
        for e in epochs {
            let mut touched = BTreeSet::new();
            for r in revs.remove(&e).unwrap_or_default() {
                if revoked.contains(&r.revoker) {
                    ignored.push((Kind::Revocation, r.target, r.revoker));
                } else {
                    touched.insert(r.target);
                    touched.insert(r.revoker);
                    index.add_rev(r.clone());
                }
            }
            for d in decs.remove(&e).unwrap_or_default() {
                if revoked.contains(&d.decider) {
                    ignored.push((Kind::Decision, d.target, d.decider));
                } else {
                    touched.insert(d.target);
                    index.add_dec(d.clone());
                }
            }
            for t in touched {
                if index.holds(t) == Some(Verdict::Revoke) {
                    revoked.insert(t);
                } else {
                    revoked.remove(&t);
                }
            }
        }
        let devices: BTreeSet<u64> = index
            .rev_of
            .keys()
            .chain(index.rev_by.keys())
            .chain(index.dec_of.keys())
            .copied()
            .collect();
        let holds: BTreeMap<u64, Verdict> = devices
            .iter()
            .filter_map(|&t| index.holds(t).map(|v| (t, v)))
            .collect();
        // A revocation is answered by a holding decision about its target,
        // or by one about its revoker that lists it in `settles`.
        let mut settled: BTreeSet<(u64, u64, u64)> = BTreeSet::new();
        for &t in holds.keys() {
            if let Some((_, top)) = index.top(t) {
                for d in top {
                    for r in index.by(t) {
                        if d.settles.contains(&(r.revoker, r.epoch)) {
                            settled.insert((r.target, r.revoker, r.epoch));
                        }
                    }
                }
            }
        }
        let live_targets = index
            .revs
            .iter()
            .filter(|r| {
                !holds.contains_key(&r.target) && !settled.contains(&(r.target, r.revoker, r.epoch))
            })
            .map(|r| r.target)
            .collect();
        let tainted = self
            .flooded
            .iter()
            .filter(|(s, _)| holds.get(s) != Some(&Verdict::Revoke))
            .flat_map(|(s, named)| named.iter().copied().chain([*s]))
            .collect();
        let signed = self
            .revocations
            .iter()
            .map(|r| (r.revoker, r.epoch))
            .chain(self.decisions.iter().map(|d| (d.decider, d.epoch)))
            .collect();
        Analysis {
            index,
            holds,
            live_targets,
            settled,
            tainted,
            ignored,
            signed,
        }
    }

    /// Every device a record names.
    pub fn devices(&self) -> BTreeSet<u64> {
        self.revocations
            .iter()
            .flat_map(|r| [r.target, r.revoker])
            .chain(self.decisions.iter().flat_map(|d| [d.target, d.decider]))
            .chain(
                self.flooded
                    .iter()
                    .flat_map(|(s, n)| n.iter().copied().chain([*s])),
            )
            .collect()
    }

    fn outcome(&self, devices: &BTreeSet<u64>) -> (Vec<State>, Vec<(Kind, u64, u64)>) {
        let a = self.analyze();
        let mut ignored = a.ignored.clone();
        ignored.sort_unstable_by_key(|&(k, t, s)| (k == Kind::Decision, t, s));
        (devices.iter().map(|&d| a.state(d)).collect(), ignored)
    }

    /// Setting names of records that can be deleted (design 3.3): beyond
    /// the newest [`KEEP_PER_TARGET`] records of a target, removed a target
    /// at a time and only where no device's state, and no record's being
    /// ignored, changes. At most [`PRUNE_TARGETS`] targets per call, each
    /// one [`Ledger::analyze`].
    pub fn prunable(&self) -> Vec<String> {
        let devices = self.devices();
        let mut work = self.clone();
        let want = work.outcome(&devices);
        let mut out = Vec::new();
        let mut per: BTreeMap<u64, Vec<(u64, Kind, u64)>> = BTreeMap::new();
        for r in &self.revocations {
            per.entry(r.target)
                .or_default()
                .push((r.epoch, Kind::Revocation, r.revoker));
        }
        for d in &self.decisions {
            per.entry(d.target)
                .or_default()
                .push((d.epoch, Kind::Decision, d.decider));
        }
        for (t, mut recs) in per
            .into_iter()
            .filter(|(_, r)| r.len() > KEEP_PER_TARGET)
            .take(PRUNE_TARGETS)
        {
            recs.sort_unstable_by_key(|a| std::cmp::Reverse(a.0));
            let gone: Vec<(Kind, u64)> = recs
                .into_iter()
                .skip(KEEP_PER_TARGET)
                .map(|(_, k, s)| (k, s))
                .collect();
            let mut trial = work.clone();
            trial
                .revocations
                .retain(|r| !(r.target == t && gone.contains(&(Kind::Revocation, r.revoker))));
            trial
                .decisions
                .retain(|d| !(d.target == t && gone.contains(&(Kind::Decision, d.decider))));
            if trial.outcome(&devices) == want {
                work = trial;
                out.extend(gone.into_iter().map(|(k, s)| match k {
                    Kind::Revocation => revocation_name(t, s),
                    Kind::Decision => decision_name(t, s),
                }));
            }
        }
        out
    }

    /// Device `t`'s state (a whole [`Ledger::analyze`]; ask the analysis for
    /// many devices).
    pub fn state(&self, t: u64) -> State {
        self.analyze().state(t)
    }
}

impl Analysis {
    /// What a holding decision says about `t`, if one does.
    pub fn holds(&self, t: u64) -> Option<Verdict> {
        self.holds.get(&t).copied()
    }

    /// Not answered by a decision: neither a holding decision about its
    /// target, nor a holding decision about its revoker that settles it.
    fn live(&self, r: &DeviceRevocation) -> bool {
        !self.holds.contains_key(&r.target)
            && !self.settled.contains(&(r.target, r.revoker, r.epoch))
    }

    /// A revocation is contested when it is a dispute record, or its revoker
    /// is itself named by a live revocation or revoked by a decision.
    fn contested(&self, r: &DeviceRevocation) -> bool {
        r.reason == Reason::Dispute
            || self.live_targets.contains(&r.revoker)
            || self.holds(r.revoker) == Some(Verdict::Revoke)
    }

    /// A decision about `t` made by a device that a decision at the same
    /// epoch revokes: they were written without seeing each other (or one
    /// answers the other at its epoch), which is a dispute.
    fn mutual(&self, t: u64) -> bool {
        let Some((m, top)) = self.index.top(t) else {
            return false;
        };
        top.iter().any(|d| {
            self.holds(d.decider) == Some(Verdict::Revoke)
                && self.index.top(d.decider).is_some_and(|(e, _)| e == m)
        })
    }

    /// Device `t`'s state.
    pub fn state(&self, t: u64) -> State {
        // Named by records that could not be read: disputed until a
        // decision settles it either way (never active).
        if self.tainted.contains(&t) && self.holds(t).is_none() {
            return State::Disputed;
        }
        if self.index.disagree(t) || self.mutual(t) {
            return State::Disputed;
        }
        match self.holds(t) {
            Some(Verdict::Keep) => return State::Kept,
            Some(Verdict::Revoke) => return State::SettledRevoked,
            None => {}
        }
        if self
            .index
            .of(t)
            .chain(self.index.by(t))
            .any(|r| self.live(r) && self.contested(r))
        {
            return State::Disputed;
        }
        if self.live_targets.contains(&t) {
            return State::RevokedUnsettled;
        }
        State::Active
    }

    /// The epoch for a new record about the devices in `about`: one more
    /// than every record taken in, leaving out the records those devices
    /// signed themselves (so that a device about to be revoked cannot block
    /// it with a record at [`MAX_EPOCH`]; its later records are then ignored
    /// anyway). `None` above [`MAX_EPOCH`].
    pub fn next_epoch(&self, about: &[u64]) -> Option<u64> {
        let n = self
            .index
            .revs
            .iter()
            .filter(|r| !about.contains(&r.revoker))
            .map(|r| r.epoch)
            .chain(
                self.index
                    .decs
                    .iter()
                    .filter(|d| !about.contains(&d.decider))
                    .map(|d| d.epoch),
            )
            .max()
            .unwrap_or(0)
            .checked_add(1)?;
        (n <= MAX_EPOCH).then_some(n)
    }

    /// An epoch for new records about the devices in `about`: from
    /// [`Analysis::next_epoch`] up, skipping every epoch at which one of
    /// them signed a record (even an ignored one), so that none of their
    /// records is read together with the new ones.
    pub fn fresh_epoch(&self, about: &[u64]) -> Option<u64> {
        let mut e = self.next_epoch(about)?;
        while about.iter().any(|s| self.signed.contains(&(*s, e))) {
            e = e.checked_add(1).filter(|e| *e <= MAX_EPOCH)?;
        }
        Some(e)
    }

    /// The devices whose records reach `epoch` or above, other than those
    /// in `about`: what stops [`Analysis::next_epoch`].
    pub fn high_signers(&self, about: &[u64]) -> BTreeSet<u64> {
        let top = self
            .index
            .revs
            .iter()
            .filter(|r| !about.contains(&r.revoker))
            .map(|r| (r.revoker, r.epoch))
            .chain(
                self.index
                    .decs
                    .iter()
                    .filter(|d| !about.contains(&d.decider))
                    .map(|d| (d.decider, d.epoch)),
            )
            .map(|(_, e)| e)
            .max()
            .unwrap_or(0);
        self.index
            .revs
            .iter()
            .map(|r| (r.revoker, r.epoch))
            .chain(self.index.decs.iter().map(|d| (d.decider, d.epoch)))
            .filter(|(s, e)| *e == top && !about.contains(s))
            .map(|(s, _)| s)
            .collect()
    }

    /// Whether `by`'s `verdict` about `target` is among the newest
    /// decisions about it.
    pub fn on_top(&self, target: u64, by: u64, verdict: Verdict) -> bool {
        self.index
            .top(target)
            .is_some_and(|(_, top)| top.iter().any(|d| d.decider == by && d.verdict == verdict))
    }

    /// Every revocation taken in that names `t` as target or revoker,
    /// `(revoker, epoch)`: what a decision about `t` settles.
    pub fn records_about(&self, t: u64) -> Vec<(u64, u64)> {
        self.index
            .of(t)
            .chain(self.index.by(t))
            .map(|r| (r.revoker, r.epoch))
            .collect()
    }

    /// Design 4.2 step 2: whether `me` must write a dispute record instead
    /// of revoking `target`: a live revocation names `me` (`target`'s or
    /// anyone else's).
    pub fn contests(&self, me: u64, _target: u64) -> bool {
        self.index.of(me).any(|r| self.live(r))
    }

    /// The live revocation records of `t`, `(revoker, epoch)`: what a
    /// decision about it settles.
    pub fn unsettled_of(&self, t: u64) -> Vec<(u64, u64)> {
        self.index
            .of(t)
            .filter(|r| self.live(r))
            .map(|r| (r.revoker, r.epoch))
            .collect()
    }

    /// Whether `by` has a decision about `target` that was taken in.
    pub fn decided(&self, target: u64, by: u64, verdict: Verdict) -> bool {
        self.index
            .dec_of
            .get(&target)
            .into_iter()
            .flatten()
            .any(|&i| self.index.decs[i].decider == by && self.index.decs[i].verdict == verdict)
    }

    /// Records left out: `(kind, target, signer)`.
    pub fn ignored(&self) -> &[(Kind, u64, u64)] {
        &self.ignored
    }
}

#[cfg(test)]
mod tests;
