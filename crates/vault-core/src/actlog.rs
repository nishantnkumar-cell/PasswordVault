//! The tamper-evident activity log (docs/design/activity-log.md 3.1, 3.2,
//! 3.4, 5): hash-chained entries, segments signed with the device key, and
//! the notes made while locked, signed with the standby key.
//!
//! This module only builds and checks; `vaultd` decides when to append,
//! seal, store and prune.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::device::{DeviceKey, DevicePublic, StandbyKey, StandbyPublic};
use crate::error::Error;
use crate::identity::SignContext;
use crate::item::SYSTEM_RECORD_SCHEMA;

/// Largest encoded entry.
pub const MAX_ENTRY: usize = 512;
/// Longest client name in an entry.
pub const MAX_CLIENT: usize = 64;
/// Largest event-specific detail.
pub const MAX_EXTRA: usize = 128;
/// Entries in a segment before it is sealed.
pub const MAX_ENTRIES: usize = 256;
/// Seconds before an open segment is sealed.
pub const SEAL_AFTER: u64 = 24 * 3600;
/// Pending notes kept while locked.
pub const MAX_PENDING: usize = 1000;

/// Event codes (3.5).
pub mod event {
    /// Unlocked.
    pub const UNLOCK: u16 = 1;
    /// An unlock failed.
    pub const UNLOCK_FAILED: u16 = 2;
    /// Locked (idle, suspend, panic, by hand).
    pub const LOCK: u16 = 3;
    /// Secret fields shown or sent to a client.
    pub const ITEM_OPENED: u16 = 10;
    /// Filled in a browser or phone.
    pub const FILL: u16 = 11;
    /// A one-time code read.
    pub const TOTP: u16 = 12;
    /// An SSH, OpenPGP or passkey use.
    pub const KEY_USE: u16 = 13;
    /// An export.
    pub const EXPORT: u16 = 20;
    /// An emergency sheet or recovery code made.
    pub const RECOVERY_MADE: u16 = 21;
    /// An unlock method added, removed or revoked.
    pub const SLOT_CHANGED: u16 = 30;
    /// A device enrolled or revoked.
    pub const DEVICE: u16 = 31;
    /// A share released, emergency access allowed or refused.
    pub const SHARE: u16 = 32;
    /// Travel mode on or off.
    pub const TRAVEL: u16 = 33;
    /// A panic lock sent or received.
    pub const PANIC: u16 = 34;
    /// Settings changed.
    pub const SETTINGS: u16 = 40;
    /// Log cleared or pending notes dropped.
    pub const LOG_CLEARED: u16 = 50;
    /// Every code above, for decoders.
    pub const ALL: [u16; 16] = [
        UNLOCK,
        UNLOCK_FAILED,
        LOCK,
        ITEM_OPENED,
        FILL,
        TOTP,
        KEY_USE,
        EXPORT,
        RECOVERY_MADE,
        SLOT_CHANGED,
        DEVICE,
        SHARE,
        TRAVEL,
        PANIC,
        SETTINGS,
        LOG_CLEARED,
    ];
}

/// One log entry (3.1).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct LogEntry {
    /// Per device, from 0, one more per entry.
    pub seq: u64,
    /// Unix seconds, the device's clock.
    pub time: u64,
    /// Event code ([`event`]).
    pub event: u16,
    /// Whether it succeeded.
    pub ok: bool,
    /// The item, only when the person chose full detail.
    pub item: Option<[u8; 16]>,
    /// The collection the item is in.
    pub vault: Option<[u8; 16]>,
    /// The paired client or program.
    pub client: String,
    /// Event-specific detail (a factor kind, an issuer, ...).
    pub extra: Vec<u8>,
    /// Hash of the previous entry, or the genesis hash for `seq` 0 (or the
    /// pruned predecessor's hash).
    pub prev: [u8; 32],
}

impl LogEntry {
    fn check(&self) -> Result<(), Error> {
        if !event::ALL.contains(&self.event)
            || self.client.len() > MAX_CLIENT
            || self.client.chars().any(char::is_control)
            || self.extra.len() > MAX_EXTRA
        {
            return Err(Error::Malformed);
        }
        let n = postcard::to_allocvec(self)
            .map_err(|_| Error::Malformed)?
            .len();
        if n > MAX_ENTRY {
            return Err(Error::Malformed);
        }
        Ok(())
    }
}

fn h(parts: &[&[u8]]) -> [u8; 32] {
    let mut d = Sha256::new();
    for p in parts {
        d.update(p);
    }
    d.finalize().into()
}

/// `entry_hash(e)` (3.1).
pub fn entry_hash(vault_id: &[u8; 16], device_id: u64, e: &LogEntry) -> Result<[u8; 32], Error> {
    let enc = postcard::to_allocvec(e).map_err(|_| Error::Malformed)?;
    Ok(h(&[
        b"vault/log-entry/v1",
        vault_id,
        &device_id.to_le_bytes(),
        &enc,
    ]))
}

/// The hash the first entry of a device's chain points at.
pub fn genesis(vault_id: &[u8; 16], device_id: u64, device_fp: &[u8; 32]) -> [u8; 32] {
    h(&[
        b"vault/log-genesis/v1",
        vault_id,
        &device_id.to_le_bytes(),
        device_fp,
    ])
}

/// The item id a device's segment is stored under (3.2).
pub fn segment_id(vault_id: &[u8; 16], device_id: u64, segment_no: u64) -> [u8; 16] {
    let full = h(&[
        b"vault/log-segment-id/v1",
        vault_id,
        &device_id.to_le_bytes(),
        &segment_no.to_le_bytes(),
    ]);
    let mut id = [0u8; 16];
    id.copy_from_slice(&full[..16]);
    id
}

/// A signed run of entries (3.2), stored as a system record.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct LogSegment {
    /// Format version, 1.
    pub version: u8,
    /// The device that wrote it.
    pub device_id: u64,
    /// Fingerprint of the device key that signed it.
    pub device_fp: [u8; 32],
    /// Segment number, from 0 per device.
    pub segment_no: u64,
    /// `seq` of the first entry.
    pub first_seq: u64,
    /// The entries, 1 to 256.
    pub entries: Vec<LogEntry>,
    /// `entry_hash` of the last entry.
    pub head: [u8; 32],
    /// Device key signature (context `secret-vault/log/v1`).
    pub sig: Vec<u8>,
}

#[derive(Serialize)]
struct SignedPart<'a> {
    vault_id: &'a [u8; 16],
    version: u8,
    device_id: u64,
    device_fp: &'a [u8; 32],
    segment_no: u64,
    first_seq: u64,
    count: u64,
    head: &'a [u8; 32],
}

/// System record kinds (README B5); only log segments so far.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum SystemRecord {
    /// A log segment.
    LogSegment(LogSegment),
}

impl LogSegment {
    /// Build and sign a segment from entries that already chain (the
    /// caller made them with [`Chain::append`]).
    pub fn seal(
        key: &DeviceKey,
        vault_id: &[u8; 16],
        device_id: u64,
        segment_no: u64,
        entries: Vec<LogEntry>,
    ) -> Result<LogSegment, Error> {
        let first = entries.first().ok_or(Error::Malformed)?;
        let first_seq = first.seq;
        if entries.len() > MAX_ENTRIES {
            return Err(Error::Malformed);
        }
        let mut head = first.prev;
        for (i, e) in entries.iter().enumerate() {
            e.check()?;
            if e.seq != first_seq + i as u64 || e.prev != head {
                return Err(Error::Malformed);
            }
            head = entry_hash(vault_id, device_id, e)?;
        }
        let device_fp = key.public().fingerprint();
        let mut s = LogSegment {
            version: 1,
            device_id,
            device_fp,
            segment_no,
            first_seq,
            entries,
            head,
            sig: Vec::new(),
        };
        s.sig = key.sign_for(SignContext::Log, &s.signed(vault_id)?)?;
        Ok(s)
    }

    fn signed(&self, vault_id: &[u8; 16]) -> Result<Vec<u8>, Error> {
        postcard::to_allocvec(&SignedPart {
            vault_id,
            version: self.version,
            device_id: self.device_id,
            device_fp: &self.device_fp,
            segment_no: self.segment_no,
            first_seq: self.first_seq,
            count: self.entries.len() as u64,
            head: &self.head,
        })
        .map_err(|_| Error::Malformed)
    }

    /// Check the signature with `key` (which must be the one the segment
    /// names) and that the entries chain to `head`, with consecutive `seq`.
    pub fn verify(&self, vault_id: &[u8; 16], key: &DevicePublic) -> Result<(), Error> {
        if self.version != 1
            || self.entries.is_empty()
            || self.entries.len() > MAX_ENTRIES
            || key.fingerprint() != self.device_fp
        {
            return Err(Error::Malformed);
        }
        if !key.verify_for(SignContext::Log, &self.signed(vault_id)?, &self.sig) {
            return Err(Error::BadSignature);
        }
        let mut head = self.entries[0].prev;
        for (i, e) in self.entries.iter().enumerate() {
            e.check()?;
            if e.seq
                != self
                    .first_seq
                    .checked_add(i as u64)
                    .ok_or(Error::Malformed)?
                || e.prev != head
            {
                return Err(Error::CorruptItem);
            }
            head = entry_hash(vault_id, self.device_id, e)?;
        }
        if head != self.head {
            return Err(Error::CorruptItem);
        }
        Ok(())
    }

    /// The system record bytes: schema byte 4, then the record.
    pub fn to_record(&self) -> Result<Vec<u8>, Error> {
        let mut out = vec![SYSTEM_RECORD_SCHEMA];
        out.extend(
            postcard::to_allocvec(&SystemRecord::LogSegment(self.clone()))
                .map_err(|_| Error::Malformed)?,
        );
        Ok(out)
    }

    /// Read a segment back from its system record (canonical: trailing
    /// bytes and other encodings of the same values are refused). The signature is not checked here.
    pub fn from_record(b: &[u8]) -> Result<LogSegment, Error> {
        let (&schema, rest) = b.split_first().ok_or(Error::Malformed)?;
        if schema != SYSTEM_RECORD_SCHEMA {
            return Err(Error::Malformed);
        }
        let (rec, tail): (SystemRecord, _) =
            postcard::take_from_bytes(rest).map_err(|_| Error::Malformed)?;
        if !tail.is_empty() {
            return Err(Error::Malformed);
        }
        let SystemRecord::LogSegment(s) = rec;
        // One encoding per segment: overlong numbers are refused.
        if s.to_record()? != b {
            return Err(Error::Malformed);
        }
        Ok(s)
    }
}

/// Appends entries to one device's chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Chain {
    /// The vault.
    pub vault_id: [u8; 16],
    /// The device that wrote it.
    pub device_id: u64,
    /// The seq the next entry gets.
    pub next_seq: u64,
    /// Hash of the newest entry (or genesis).
    pub head: [u8; 32],
}

impl Chain {
    /// A new chain for a device whose device key has fingerprint `fp`.
    pub fn start(vault_id: [u8; 16], device_id: u64, fp: &[u8; 32]) -> Chain {
        Chain {
            vault_id,
            device_id,
            next_seq: 0,
            head: genesis(&vault_id, device_id, fp),
        }
    }

    /// Make the next entry and move the head on.
    #[allow(clippy::too_many_arguments)]
    pub fn append(
        &mut self,
        time: u64,
        event: u16,
        ok: bool,
        item: Option<[u8; 16]>,
        vault: Option<[u8; 16]>,
        client: &str,
        extra: &[u8],
    ) -> Result<LogEntry, Error> {
        let mut client: String = client.chars().filter(|c| !c.is_control()).collect();
        while client.len() > MAX_CLIENT {
            client.pop();
        }
        let e = LogEntry {
            seq: self.next_seq,
            time,
            event,
            ok,
            item,
            vault,
            client,
            extra: extra
                .get(..MAX_EXTRA.min(extra.len()))
                .unwrap_or(extra)
                .to_vec(),
            prev: self.head,
        };
        e.check()?;
        self.head = entry_hash(&self.vault_id, self.device_id, &e)?;
        self.next_seq += 1;
        Ok(e)
    }
}

/// What [`verify_device_log`] found for one device.
#[derive(Clone, Debug, PartialEq, Eq, Default)]
pub struct Verified {
    /// Entries that verified, oldest first.
    pub entries: Vec<LogEntry>,
    /// Missing `seq` ranges between kept segments (inclusive).
    pub gaps: Vec<(u64, u64)>,
    /// The oldest kept entry does not start at genesis: older history was
    /// pruned (shown as "history starts here", not a gap).
    pub pruned: bool,
    /// Segments that did not verify, by number.
    pub bad: Vec<u64>,
}

/// Verify one device's segments (5, "Verify"): each signed by a device key
/// the registry lists for that device (`keys`, current or previous),
/// chains intact, consecutive segments linked. Segments may come in any
/// order. `fp_genesis` gives the genesis for a device key fingerprint, to
/// tell a pruned start from the real one.
pub fn verify_device_log(
    vault_id: &[u8; 16],
    device_id: u64,
    mut segments: Vec<LogSegment>,
    keys: &[DevicePublic],
) -> Verified {
    segments.sort_by_key(|s| s.segment_no);
    let mut out = Verified::default();
    let mut last: Option<(u64, [u8; 32])> = None; // (next seq, head)
    for s in segments {
        let key = keys.iter().find(|k| k.fingerprint() == s.device_fp);
        let ok = s.device_id == device_id && key.is_some_and(|k| s.verify(vault_id, k).is_ok());
        if !ok {
            out.bad.push(s.segment_no);
            continue;
        }
        let first = &s.entries[0];
        match last {
            None => {
                out.pruned =
                    first.prev != genesis(vault_id, device_id, &s.device_fp) || first.seq != 0;
            }
            Some((next, head)) => {
                if first.seq != next || first.prev != head {
                    if first.seq > next {
                        out.gaps.push((next, first.seq - 1));
                    } else {
                        // Overlap or a fork: keep the first one seen.
                        out.bad.push(s.segment_no);
                        continue;
                    }
                }
            }
        }
        last = Some((first.seq + s.entries.len() as u64, s.head));
        out.entries.extend(s.entries);
    }
    out
}

/// A note made while locked (3.4): no item or collection ids, by type.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PendingNote {
    /// Unix seconds.
    pub time: u64,
    /// Event code ([`event`]).
    pub event: u16,
    /// Whether it succeeded.
    pub ok: bool,
    /// Factor kind, or panic issuer and counter.
    pub extra: Vec<u8>,
}

/// Events a locked device may note.
pub const PENDING_EVENTS: [u16; 4] = [
    event::UNLOCK,
    event::UNLOCK_FAILED,
    event::LOCK,
    event::PANIC,
];

#[derive(Serialize)]
struct PendingSigned<'a> {
    vault_id: &'a [u8; 16],
    device_id: u64,
    note: &'a PendingNote,
}

impl PendingNote {
    fn check(&self) -> Result<(), Error> {
        if !PENDING_EVENTS.contains(&self.event) || self.extra.len() > 24 {
            return Err(Error::Malformed);
        }
        Ok(())
    }

    /// Sign with the standby key: `postcard(note) || sig` as one line's bytes.
    pub fn sign(
        &self,
        key: &StandbyKey,
        vault_id: &[u8; 16],
        device_id: u64,
    ) -> Result<Vec<u8>, Error> {
        self.check()?;
        let msg = postcard::to_allocvec(&PendingSigned {
            vault_id,
            device_id,
            note: self,
        })
        .map_err(|_| Error::Malformed)?;
        let sig = key.sign_for(SignContext::LogPending, &msg)?;
        postcard::to_allocvec(&(self, sig)).map_err(|_| Error::Malformed)
    }

    /// Open a signed note; refuses notes not signed by `key`.
    pub fn open(
        b: &[u8],
        key: &StandbyPublic,
        vault_id: &[u8; 16],
        device_id: u64,
    ) -> Result<PendingNote, Error> {
        let ((note, sig), tail): ((PendingNote, Vec<u8>), _) =
            postcard::take_from_bytes(b).map_err(|_| Error::Malformed)?;
        if !tail.is_empty() {
            return Err(Error::Malformed);
        }
        note.check()?;
        let msg = postcard::to_allocvec(&PendingSigned {
            vault_id,
            device_id,
            note: &note,
        })
        .map_err(|_| Error::Malformed)?;
        if !key.verify_for(SignContext::LogPending, &msg, &sig) {
            return Err(Error::BadSignature);
        }
        Ok(note)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VID: [u8; 16] = [3; 16];

    fn chain_of(key: &DeviceKey, n: usize) -> (Chain, Vec<LogEntry>) {
        let mut c = Chain::start(VID, 9, &key.public().fingerprint());
        let es = (0..n)
            .map(|i| {
                c.append(
                    1000 + i as u64,
                    event::ITEM_OPENED,
                    true,
                    Some([i as u8; 16]),
                    None,
                    "cli",
                    b"",
                )
                .unwrap()
            })
            .collect();
        (c, es)
    }

    #[test]
    fn vectors_are_pinned() {
        let g = genesis(&VID, 9, &[1; 32]);
        let id = segment_id(&VID, 9, 2);
        let e = LogEntry {
            seq: 0,
            time: 1,
            event: event::UNLOCK,
            ok: true,
            item: None,
            vault: None,
            client: "cli".into(),
            extra: vec![1],
            prev: g,
        };
        let eh = entry_hash(&VID, 9, &e).unwrap();
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        // Recomputed from the spec text.
        let want_g: [u8; 32] = Sha256::new()
            .chain_update(b"vault/log-genesis/v1")
            .chain_update(VID)
            .chain_update(9u64.to_le_bytes())
            .chain_update([1u8; 32])
            .finalize()
            .into();
        assert_eq!(g, want_g);
        // Computed independently from the spec text (Python hashlib, postcard
        // encoding written out by hand).
        assert_eq!(
            hex(&g),
            "b718e5bcd50d7e7de6baea7cc92cdab65fa430e6faf6e5cdf582e87b6f31fb5e"
        );
        assert_eq!(
            hex(&eh),
            "90749de581e778255eaa1441c0be335a37a7e64efbb263674541f86355c826e1"
        );
        assert_eq!(hex(&id), "f9c613653aa6d9d5eb9ce141c31bcd1b");
        assert_eq!(
            segment_id(&VID, 9, 2),
            segment_id(&VID, 9, 2),
            "deterministic"
        );
        assert_ne!(segment_id(&VID, 9, 2), segment_id(&VID, 10, 2));
        assert_ne!(segment_id(&VID, 9, 2), segment_id(&VID, 9, 3));
    }

    #[test]
    fn segments_verify_and_tampering_is_caught() {
        let key = DeviceKey::generate(&mut crate::rng::OsRandom).unwrap();
        let other = DeviceKey::generate(&mut crate::rng::OsRandom).unwrap();
        let (_, es) = chain_of(&key, 5);
        let s = LogSegment::seal(&key, &VID, 9, 0, es.clone()).unwrap();
        s.verify(&VID, &key.public()).unwrap();
        let back = LogSegment::from_record(&s.to_record().unwrap()).unwrap();
        assert_eq!(back, s);
        let mut rec = s.to_record().unwrap();
        rec.push(0);
        assert!(LogSegment::from_record(&rec).is_err());
        assert!(LogSegment::from_record(&[1, 2, 3]).is_err());
        // Wrong key, wrong vault.
        assert!(s.verify(&VID, &other.public()).is_err());
        assert!(s.verify(&[4; 16], &key.public()).is_err());
        // Delete, swap, change entries.
        let mut t = s.clone();
        t.entries.remove(2);
        assert!(t.verify(&VID, &key.public()).is_err());
        let mut t = s.clone();
        t.entries.swap(1, 2);
        assert!(t.verify(&VID, &key.public()).is_err());
        let mut t = s.clone();
        t.entries[3].ok = false;
        assert!(t.verify(&VID, &key.public()).is_err());
        let mut t = s.clone();
        t.entries.pop();
        assert!(t.verify(&VID, &key.public()).is_err());
        let mut t = s.clone();
        t.segment_no = 1;
        assert!(t.verify(&VID, &key.public()).is_err());
        // Entries that do not chain are not sealed.
        let mut broken = es.clone();
        broken.swap(0, 1);
        assert!(LogSegment::seal(&key, &VID, 9, 0, broken).is_err());
        assert!(LogSegment::seal(&key, &VID, 9, 0, Vec::new()).is_err());
    }

    #[test]
    fn device_logs_report_gaps_pruning_and_bad_segments() {
        let key = DeviceKey::generate(&mut crate::rng::OsRandom).unwrap();
        let (_, es) = chain_of(&key, 9);
        let seg = |no: u64, r: std::ops::Range<usize>| {
            LogSegment::seal(&key, &VID, 9, no, es[r].to_vec()).unwrap()
        };
        let all = vec![seg(2, 6..9), seg(0, 0..3), seg(1, 3..6)];
        let keys = [key.public()];
        let v = verify_device_log(&VID, 9, all.clone(), &keys);
        assert_eq!(v.entries.len(), 9);
        assert!(v.gaps.is_empty() && v.bad.is_empty() && !v.pruned);
        // A dropped middle segment is a gap.
        let v = verify_device_log(&VID, 9, vec![all[0].clone(), all[1].clone()], &keys);
        assert_eq!(v.gaps, vec![(3, 5)]);
        // The oldest pruned: no gap, "history starts here".
        let v = verify_device_log(&VID, 9, vec![all[0].clone(), all[2].clone()], &keys);
        assert!(v.pruned && v.gaps.is_empty());
        // A key the registry does not list.
        let v = verify_device_log(
            &VID,
            9,
            all.clone(),
            &[DeviceKey::generate(&mut crate::rng::OsRandom)
                .unwrap()
                .public()],
        );
        assert_eq!(v.bad.len(), 3);
        // Filed under another device.
        let v = verify_device_log(&VID, 10, all, &keys);
        assert_eq!(v.bad.len(), 3);
    }

    #[test]
    fn entries_are_bounded() {
        let key = DeviceKey::generate(&mut crate::rng::OsRandom).unwrap();
        let mut c = Chain::start(VID, 9, &key.public().fingerprint());
        let e = c
            .append(
                1,
                event::FILL,
                true,
                None,
                None,
                &"x\n".repeat(100),
                &[0; 500],
            )
            .unwrap();
        assert!(e.client.len() <= MAX_CLIENT && !e.client.contains('\n'));
        assert_eq!(e.extra.len(), MAX_EXTRA);
        assert!(c.append(1, 999, true, None, None, "", b"").is_err());
        assert_eq!(c.next_seq, 1);
    }

    #[test]
    fn pending_notes_are_signed_and_carry_no_ids() {
        let k = StandbyKey::generate(&mut crate::tests::TestRng(8)).unwrap();
        let n = PendingNote {
            time: 5,
            event: event::UNLOCK_FAILED,
            ok: false,
            extra: vec![1],
        };
        let b = n.sign(&k, &VID, 9).unwrap();
        assert_eq!(PendingNote::open(&b, &k.public(), &VID, 9).unwrap(), n);
        assert!(PendingNote::open(&b, &k.public(), &VID, 10).is_err());
        assert!(
            PendingNote::open(
                &b,
                &StandbyKey::generate(&mut crate::tests::TestRng(9))
                    .unwrap()
                    .public(),
                &VID,
                9
            )
            .is_err()
        );
        let mut t = b.clone();
        t[1] ^= 1;
        assert!(PendingNote::open(&t, &k.public(), &VID, 9).is_err());
        // Only lock-screen events.
        let bad = PendingNote {
            event: event::ITEM_OPENED,
            ..n.clone()
        };
        assert!(bad.sign(&k, &VID, 9).is_err());
        let long = PendingNote {
            extra: vec![0; 25],
            ..n
        };
        assert!(long.sign(&k, &VID, 9).is_err());
    }
}
