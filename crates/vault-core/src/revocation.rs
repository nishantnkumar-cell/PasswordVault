//! Device revocations and decisions (docs/design/device-management.md 3.3,
//! 4.5): synced settings `device-revoked/<target>/<revoker>` and
//! `device-decision/<target>/<decider>`, each signed by the writing device's
//! key, and the one deterministic way every device turns them into each
//! device's state.

use serde::{Deserialize, Serialize};

use crate::Error;
use crate::device::{DeviceKey, DevicePublic};
use crate::format;
use crate::identity::SignContext;

/// Prefix of every revocation setting name.
pub const REVOKED_PREFIX: &str = "device-revoked/";
/// Prefix of every decision setting name.
pub const DECISION_PREFIX: &str = "device-decision/";
/// Records kept per target by [`Ledger::prunable`] (design 3.3).
pub const KEEP_PER_TARGET: usize = 4;
/// Most `(revoker, epoch)` pairs a decision may settle.
pub const MAX_SETTLES: usize = 64;
/// Most records a reader takes in.
pub const MAX_RECORDS: usize = 1024;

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
        if self.target == self.revoker {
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
        if self.settles.len() > MAX_SETTLES {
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
    /// In a mutual or cyclic revocation, a dispute record, or decisions that
    /// disagree: nothing automatic happens until the person resolves it.
    Disputed,
}

impl State {
    /// Whether keys must no longer reach the device.
    pub fn is_revoked(self) -> bool {
        matches!(self, State::RevokedUnsettled | State::SettledRevoked)
    }
}

/// Every verified revocation and decision, and what they add up to.
#[derive(Clone, Debug, Default)]
pub struct Ledger {
    /// Revocation records.
    pub revocations: Vec<DeviceRevocation>,
    /// Decision records.
    pub decisions: Vec<DeviceDecision>,
}

impl Ledger {
    /// The highest-epoch decisions about `t`, with their epoch.
    fn top(&self, t: u64) -> Option<(u64, Vec<&DeviceDecision>)> {
        let m = self
            .decisions
            .iter()
            .filter(|d| d.target == t)
            .map(|d| d.epoch)
            .max()?;
        Some((
            m,
            self.decisions
                .iter()
                .filter(|d| d.target == t && d.epoch == m)
                .collect(),
        ))
    }

    /// What decides `t`, if a decision does: the highest-epoch decisions all
    /// agree, and no revocation of `t` or by `t` that they do not settle has
    /// the same or a higher epoch. (Design 4.5 step 1 says "higher"; a record
    /// at the same epoch that the decision does not list was written
    /// concurrently without seeing it, which the design treats as a dispute.)
    fn holds(&self, t: u64) -> Option<Verdict> {
        let (m, top) = self.top(t)?;
        let v = top[0].verdict;
        if top.iter().any(|d| d.verdict != v) {
            return None;
        }
        let undermined = self.revocations.iter().any(|r| {
            (r.target == t || r.revoker == t)
                && r.epoch >= m
                && !top
                    .iter()
                    .any(|d| d.settles.contains(&(r.revoker, r.epoch)))
        });
        (!undermined).then_some(v)
    }

    /// Whether revocation `r` still counts: no decision about its target
    /// holds.
    fn live(&self, r: &DeviceRevocation) -> bool {
        self.holds(r.target).is_none()
    }

    /// A revocation is contested when it is a dispute record, or its revoker
    /// is itself named by a live revocation or revoked by a decision.
    fn contested(&self, r: &DeviceRevocation) -> bool {
        r.reason == Reason::Dispute
            || self
                .revocations
                .iter()
                .any(|q| q.target == r.revoker && self.live(q))
            || self.holds(r.revoker) == Some(Verdict::Revoke)
    }

    /// Device `t`'s state.
    pub fn state(&self, t: u64) -> State {
        if let Some((_, top)) = self.top(t)
            && top.iter().any(|d| d.verdict != top[0].verdict)
        {
            return State::Disputed;
        }
        match self.holds(t) {
            Some(Verdict::Keep) => return State::Kept,
            Some(Verdict::Revoke) => return State::SettledRevoked,
            None => {}
        }
        let live = |r: &&DeviceRevocation| self.live(r);
        if self
            .revocations
            .iter()
            .filter(|r| r.target == t || r.revoker == t)
            .filter(live)
            .any(|r| self.contested(r))
        {
            return State::Disputed;
        }
        if self
            .revocations
            .iter()
            .filter(|r| r.target == t)
            .any(|r| self.live(r))
        {
            return State::RevokedUnsettled;
        }
        State::Active
    }

    /// The epoch for a new record: one more than every record's. `None`
    /// when that would overflow.
    pub fn next_epoch(&self) -> Option<u64> {
        self.revocations
            .iter()
            .map(|r| r.epoch)
            .chain(self.decisions.iter().map(|d| d.epoch))
            .max()
            .unwrap_or(0)
            .checked_add(1)
    }

    /// Design 4.2 step 2: whether `me` must write a dispute record instead
    /// of revoking `target`: a live revocation names `me`, or `target` has
    /// revoked `me` at any time.
    pub fn contests(&self, me: u64, target: u64) -> bool {
        self.revocations
            .iter()
            .any(|r| r.target == me && (r.revoker == target || self.live(r)))
    }

    /// The revocation records of `t` that the decisions about it would
    /// settle: every one not already settled by a holding decision.
    pub fn unsettled_of(&self, t: u64) -> Vec<(u64, u64)> {
        self.revocations
            .iter()
            .filter(|r| r.target == t && self.live(r))
            .map(|r| (r.revoker, r.epoch))
            .collect()
    }

    fn devices(&self) -> std::collections::BTreeSet<u64> {
        self.revocations
            .iter()
            .flat_map(|r| [r.target, r.revoker])
            .chain(self.decisions.iter().flat_map(|d| [d.target, d.decider]))
            .collect()
    }

    /// Setting names that may be deleted: beyond the newest
    /// [`KEEP_PER_TARGET`] records of a target, and only where deleting them
    /// changes no device's state (so the deciding records always stay).
    pub fn prunable(&self) -> Vec<String> {
        let mut work = self.clone();
        let mut out = Vec::new();
        let targets: Vec<u64> = self.devices().into_iter().collect();
        for t in targets {
            // (epoch, kind, signer), newest first.
            let mut recs: Vec<(u64, Kind, u64)> = work
                .revocations
                .iter()
                .filter(|r| r.target == t)
                .map(|r| (r.epoch, Kind::Revocation, r.revoker))
                .chain(
                    work.decisions
                        .iter()
                        .filter(|d| d.target == t)
                        .map(|d| (d.epoch, Kind::Decision, d.decider)),
                )
                .collect();
            recs.sort_by_key(|a| std::cmp::Reverse(a.0));
            for (_, kind, signer) in recs.into_iter().skip(KEEP_PER_TARGET) {
                let before: Vec<State> = work.devices().iter().map(|&d| work.state(d)).collect();
                let mut trial = work.clone();
                match kind {
                    Kind::Revocation => trial
                        .revocations
                        .retain(|r| !(r.target == t && r.revoker == signer)),
                    Kind::Decision => trial
                        .decisions
                        .retain(|d| !(d.target == t && d.decider == signer)),
                }
                let after: Vec<State> = work.devices().iter().map(|&d| trial.state(d)).collect();
                if before == after {
                    work = trial;
                    out.push(match kind {
                        Kind::Revocation => revocation_name(t, signer),
                        Kind::Decision => decision_name(t, signer),
                    });
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests;
