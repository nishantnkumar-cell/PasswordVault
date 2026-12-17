//! The tamper-evident activity log (docs/design/activity-log.md 3.1, 3.2,
//! 3.4, 5): hash-chained entries, segments signed with the device key, and
//! the notes made while locked, signed with the standby key.
//!
//! This module only builds and checks; `vaultd` decides when to append,
//! seal, store and prune.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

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
            if first_seq.checked_add(i as u64) != Some(e.seq) || e.prev != head {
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
        let next = self.next_seq.checked_add(1).ok_or(Error::Malformed)?;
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
        self.next_seq = next;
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
    /// Segments signed by a key not in `keys` (an earlier key of the device,
    /// or a forgery: the two cannot be told apart), by number. Not checked,
    /// and their entries are not shown.
    pub foreign: Vec<u64>,
    /// Segments not checked: the signature-check budget was spent, or too
    /// many before them had bad signatures. Not shown.
    pub unchecked: Vec<u64>,
    /// Signature checks made.
    pub checks: usize,
}

/// Bad signatures after which the rest of a device's segments are not
/// checked: forged bulk costs at most this many signature checks.
pub const MAX_BAD: usize = 8;

/// Verify one device's segments (5, "Verify"): each signed by a device key
/// the registry lists for that device (`keys`, current or previous),
/// chains intact, consecutive segments linked. Segments may come in any
/// order. No limit on the work: see [`verify_device_log_bounded`].
pub fn verify_device_log(
    vault_id: &[u8; 16],
    device_id: u64,
    segments: Vec<LogSegment>,
    keys: &[DevicePublic],
) -> Verified {
    verify_device_log_bounded(vault_id, device_id, segments, keys, usize::MAX)
}

/// [`verify_device_log`] with at most `budget` signature checks, and none
/// after [`MAX_BAD`] bad signatures; segments past either limit are listed
/// in `unchecked`.
pub fn verify_device_log_bounded(
    vault_id: &[u8; 16],
    device_id: u64,
    mut segments: Vec<LogSegment>,
    keys: &[DevicePublic],
    mut budget: usize,
) -> Verified {
    segments.sort_by_key(|s| s.segment_no);
    let mut out = Verified::default();
    let mut bad_sigs = 0;
    let mut last: Option<(u64, [u8; 32])> = None; // (next seq, head)
    for s in segments {
        let key = keys.iter().find(|k| k.fingerprint() == s.device_fp);
        if s.device_id != device_id {
            out.bad.push(s.segment_no);
            continue;
        }
        let Some(key) = key else {
            out.foreign.push(s.segment_no);
            continue;
        };
        if budget == 0 || bad_sigs >= MAX_BAD {
            out.unchecked.push(s.segment_no);
            continue;
        }
        budget -= 1;
        out.checks += 1;
        if s.verify(vault_id, key).is_err() {
            bad_sigs += 1;
            out.bad.push(s.segment_no);
            continue;
        }
        let first = &s.entries[0];
        let Some(next_after) = first.seq.checked_add(s.entries.len() as u64) else {
            out.bad.push(s.segment_no);
            continue;
        };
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
        last = Some((next_after, s.head));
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

/// Factor kind bytes, the `extra` of unlock and failed-unlock entries (3.5).
pub mod factor {
    /// Master password alone.
    pub const PASSWORD: u8 = 1;
    /// Password and a FIDO2 security key.
    pub const FIDO2: u8 = 2;
    /// Password and this device's TPM.
    pub const TPM: u8 = 3;
    /// Password and a phone passkey.
    pub const PASSKEY: u8 = 4;
    /// Recovery code.
    pub const RECOVERY: u8 = 5;
    /// Quick unlock (Windows Hello, Touch ID).
    pub const QUICK: u8 = 6;
}

/// Why a lock happened, the `extra` byte of a lock entry (3.5).
pub mod lock_reason {
    /// The idle timeout.
    pub const IDLE: u8 = 1;
    /// The computer suspended, or its screen or session locked.
    pub const SUSPEND: u8 = 2;
    /// A panic lock.
    pub const PANIC: u8 = 3;
    /// Asked for (`vault lock`, the Lock button).
    pub const MANUAL: u8 = 4;
    /// `vaultd` was told to stop.
    pub const STOPPED: u8 = 5;
}

/// What a "log cleared" entry (event 50) is about: its `extra` is one of
/// these bytes and a `u64` LE count, or (16 bytes, no kind byte) the
/// rollback `(was, now)` next-seq pair.
pub mod cleared {
    /// Pending notes dropped because more than [`super::MAX_PENDING`] were kept.
    pub const PENDING_DROPPED: u8 = 1;
    /// Pending notes refused: their standby-key signature did not check.
    pub const PENDING_REFUSED: u8 = 2;
    /// Mirror records that did not open (another key, damaged, or out of
    /// order): those entries are lost.
    pub const MIRROR_LOST: u8 = 3;
    /// The local checkpoint was missing: the chain was taken up from the
    /// synced log (count = the next seq).
    pub const HEAD_RESTORED: u8 = 4;
    /// The mirror file did not start with its magic and was set aside as
    /// `log-mirror.bad` (count = its size in bytes).
    pub const MIRROR_UNREADABLE: u8 = 5;

    /// The `extra` bytes for `kind` and `n`.
    pub fn extra(kind: u8, n: u64) -> Vec<u8> {
        let mut v = vec![kind];
        v.extend_from_slice(&n.to_le_bytes());
        v
    }
}

/// Marks a folded-in pending note's `extra` as "recorded while locked"
/// (3.4): the entry's `extra` is this prefix and then the note's own.
pub const LOCKED_MARK: [u8; 2] = [0xff, b'L'];

/// Whether an entry was made from a note recorded while locked.
pub fn recorded_while_locked(e: &LogEntry) -> bool {
    PENDING_EVENTS.contains(&e.event) && e.extra.starts_with(&LOCKED_MARK)
}

impl Chain {
    /// Append a note recorded while locked, keeping its time and marking it.
    pub fn append_pending(&mut self, n: &PendingNote) -> Result<LogEntry, Error> {
        n.check()?;
        let mut extra = LOCKED_MARK.to_vec();
        extra.extend_from_slice(&n.extra);
        self.append(n.time, n.event, n.ok, None, None, "", &extra)
    }
}

// ---- log-mirror (3.4) ----

/// The mirror file's first 8 bytes.
pub const MIRROR_MAGIC: [u8; 8] = *b"VLOGM\0\0\x01";
/// Most mirror records read or kept; past this the daemon stops mirroring
/// (the entries stay in memory and reach the vault with the next write).
pub const MAX_MIRROR_RECORDS: usize = 4096;
const MIRROR_LABEL: &[u8] = b"vault/log-mirror/v1";
/// key_id, nonce, commitment, and the tag.
const MIRROR_OVERHEAD: usize = 16 + crate::crypto::NONCE_LEN + 32 + crate::crypto::TAG_LEN;

/// The key the local mirror of not-yet-written entries is encrypted under,
/// derived from the vault key (3.4). Only exists while the vault is open.
pub struct MirrorKey {
    key_id: [u8; 16],
    key: crate::secret::Key,
    device_id: u64,
}

impl crate::Vault {
    /// The mirror key of `device_id` under the current vault key and this
    /// device's key: `HKDF(ikm = vault_key || device_secret, salt =
    /// vault_id, info = "vault/log-mirror/v1" || u64 LE device_id)`, where
    /// `device_secret` is derived from the device key's seed (label
    /// `vault/device/v1/log-mirror`), so the vault key alone does not open
    /// it. Its `key_id` is the first 16 bytes of the vault key's
    /// retired-key fingerprint.
    pub fn log_mirror_key(&self, device_id: u64, device_key: &DeviceKey) -> MirrorKey {
        let fp = self.key_fingerprint(&self.vault_key);
        let mut key_id = [0u8; 16];
        key_id.copy_from_slice(&fp[..16]);
        let mut ikm = Zeroizing::new([0u8; 64]);
        ikm[..32].copy_from_slice(self.vault_key.as_bytes());
        ikm[32..].copy_from_slice(&device_key.log_mirror_secret()[..]);
        MirrorKey {
            key_id,
            key: crate::crypto::hkdf(
                &ikm[..],
                Some(&self.vault_id),
                &[MIRROR_LABEL, &device_id.to_le_bytes()],
            ),
            device_id,
        }
    }
}

/// One record of the mirror file, still encrypted.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MirrorRecord {
    /// Which vault key it is under.
    pub key_id: [u8; 16],
    nonce: [u8; crate::crypto::NONCE_LEN],
    commit: [u8; 32],
    ciphertext: Vec<u8>,
}

fn mirror_aad(device_id: u64, seq: u64) -> Vec<u8> {
    let mut aad = MIRROR_LABEL.to_vec();
    aad.extend_from_slice(&device_id.to_le_bytes());
    aad.extend_from_slice(&seq.to_le_bytes());
    aad
}

impl MirrorKey {
    /// Which vault key this is (compared with [`MirrorRecord::key_id`]).
    pub fn key_id(&self) -> [u8; 16] {
        self.key_id
    }

    /// One record for `e`, ready to append to the file:
    /// `u32 LE len || key_id || nonce || commit || AEAD(postcard(e))`, AAD
    /// `"vault/log-mirror/v1" || u64 LE device_id || u64 LE seq`.
    pub fn seal(&self, rng: &mut dyn crate::SecureRandom, e: &LogEntry) -> Result<Vec<u8>, Error> {
        e.check()?;
        let pt = Zeroizing::new(postcard::to_allocvec(e).map_err(|_| Error::Malformed)?);
        let s = crate::crypto::seal(rng, &self.key, &mirror_aad(self.device_id, e.seq), &pt)?;
        let len = 16 + s.nonce.len() + 32 + s.ciphertext.len();
        let mut out = Vec::with_capacity(4 + len);
        out.extend_from_slice(&(len as u32).to_le_bytes());
        out.extend_from_slice(&self.key_id);
        out.extend_from_slice(&s.nonce);
        out.extend_from_slice(&s.commit);
        out.extend_from_slice(&s.ciphertext);
        Ok(out)
    }

    /// Open a record that should hold entry `seq` of this key's device.
    /// A record of another device or another `seq` fails its AAD.
    pub fn open(&self, r: &MirrorRecord, seq: u64) -> Result<LogEntry, Error> {
        if r.key_id != self.key_id {
            return Err(Error::DifferentKey);
        }
        let pt = crate::crypto::open(
            &self.key,
            &r.nonce,
            &r.commit,
            &r.ciphertext,
            &mirror_aad(self.device_id, seq),
        )
        .map_err(|_| Error::CorruptItem)?;
        let e: LogEntry = crate::format::decode_canonical(pt.as_slice())?;
        e.check()?;
        if e.seq != seq {
            return Err(Error::CorruptItem);
        }
        Ok(e)
    }
}

/// What [`parse_mirror`] read.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ParsedMirror {
    /// The records, at most [`MAX_MIRROR_RECORDS`].
    pub records: Vec<MirrorRecord>,
    /// The file does not start with [`MIRROR_MAGIC`]: nothing was read.
    pub bad_magic: bool,
    /// Bytes after the last whole record (a torn append, a malformed
    /// length, or records past the cap).
    pub trailing: usize,
}

/// Read the mirror file's records, at most [`MAX_MIRROR_RECORDS`]. A torn
/// last record (a crash while appending) and anything after a malformed
/// length are left out and counted in `trailing`.
pub fn parse_mirror(file: &[u8]) -> ParsedMirror {
    let mut p = ParsedMirror::default();
    let Some(mut rest) = file.strip_prefix(&MIRROR_MAGIC[..]) else {
        p.bad_magic = !file.is_empty();
        p.trailing = file.len();
        return p;
    };
    let out = &mut p.records;
    while out.len() < MAX_MIRROR_RECORDS && rest.len() >= 4 {
        let len = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
        if !(MIRROR_OVERHEAD..=MIRROR_OVERHEAD + MAX_ENTRY).contains(&len) || rest.len() < 4 + len {
            break;
        }
        let r = &rest[4..4 + len];
        let mut nonce = [0u8; crate::crypto::NONCE_LEN];
        nonce.copy_from_slice(&r[16..16 + crate::crypto::NONCE_LEN]);
        let c = 16 + crate::crypto::NONCE_LEN;
        let mut key_id = [0u8; 16];
        key_id.copy_from_slice(&r[..16]);
        let mut commit = [0u8; 32];
        commit.copy_from_slice(&r[c..c + 32]);
        out.push(MirrorRecord {
            key_id,
            nonce,
            commit,
            ciphertext: r[c + 32..].to_vec(),
        });
        rest = &rest[4 + len..];
    }
    p.trailing = rest.len();
    p
}

// ---- log-pending (3.4) ----

/// The pending-notes file's first 8 bytes; then `u64 LE dropped` and the
/// signed notes, each `u32 LE len || note`.
pub const PENDING_MAGIC: [u8; 8] = *b"VLOGP\0\0\x01";
/// Largest signed note kept (a note and its ML-DSA-65 + Ed25519 signature).
const MAX_SIGNED_NOTE: usize = 8192;

/// The pending-notes file, decoded. The notes are not checked here.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PendingFile {
    /// Notes dropped so far because the file was full.
    pub dropped: u64,
    /// The signed notes, oldest first, at most [`MAX_PENDING`].
    pub notes: Vec<Vec<u8>>,
}

impl PendingFile {
    /// Decode a file. Anything after a malformed record is left out; records
    /// over [`MAX_PENDING`] count as dropped (oldest first).
    pub fn parse(b: &[u8]) -> PendingFile {
        let mut f = PendingFile::default();
        let Some(rest) = b.strip_prefix(&PENDING_MAGIC[..]) else {
            return f;
        };
        let Some((d, mut rest)) = rest.split_first_chunk::<8>() else {
            return f;
        };
        f.dropped = u64::from_le_bytes(*d);
        while rest.len() >= 4 {
            let len = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]) as usize;
            if len == 0 || len > MAX_SIGNED_NOTE || rest.len() < 4 + len {
                break;
            }
            f.notes.push(rest[4..4 + len].to_vec());
            if f.notes.len() > MAX_PENDING {
                f.notes.remove(0);
                f.dropped = f.dropped.saturating_add(1);
            }
            rest = &rest[4 + len..];
        }
        f
    }

    /// Add a signed note, dropping the oldest when full.
    pub fn push(&mut self, signed: Vec<u8>) {
        if signed.is_empty() || signed.len() > MAX_SIGNED_NOTE {
            return;
        }
        self.notes.push(signed);
        while self.notes.len() > MAX_PENDING {
            self.notes.remove(0);
            self.dropped = self.dropped.saturating_add(1);
        }
    }

    /// The file bytes.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = PENDING_MAGIC.to_vec();
        out.extend_from_slice(&self.dropped.to_le_bytes());
        for n in &self.notes {
            out.extend_from_slice(&(n.len() as u32).to_le_bytes());
            out.extend_from_slice(n);
        }
        out
    }
}

// ---- Privacy settings (2) ----

/// The vault setting holding [`LogSettings`].
pub const SETTINGS_NAME: &str = "activity-log";
/// Retention choices, in days.
pub const KEEP_CHOICES: [u16; 3] = [30, 90, 365];
/// Default retention.
pub const DEFAULT_KEEP: u16 = 90;

/// The synced privacy settings of the log (2): detail and retention.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogSettings {
    /// Format version, 1.
    pub version: u8,
    /// Item ids and item events are logged (the default); otherwise item
    /// events (10 to 13) are not logged and no entry names an item.
    pub full_detail: bool,
    /// Days segments are kept: 30, 90 or 365.
    pub keep_days: u16,
}

impl Default for LogSettings {
    fn default() -> Self {
        LogSettings {
            version: 1,
            full_detail: true,
            keep_days: DEFAULT_KEEP,
        }
    }
}

impl LogSettings {
    /// Read the setting's value. Anything malformed, or a retention that is
    /// not one of the choices, is the default: a value written by someone
    /// else cannot shorten retention below 30 days or lengthen it past 365.
    pub fn from_setting(b: Option<&[u8]>) -> LogSettings {
        b.and_then(|b| crate::format::decode_canonical::<LogSettings>(b).ok())
            .filter(|s| s.version == 1 && KEEP_CHOICES.contains(&s.keep_days))
            .unwrap_or_default()
    }

    /// The setting's value; `None` if `keep_days` is not a choice.
    pub fn to_setting(&self) -> Option<Vec<u8>> {
        (self.version == 1 && KEEP_CHOICES.contains(&self.keep_days))
            .then(|| crate::format::encode(self))
    }

    /// Whether events of this kind are logged at this detail.
    pub fn logs(&self, event: u16) -> bool {
        self.full_detail
            || !matches!(
                event,
                event::ITEM_OPENED | event::FILL | event::TOTP | event::KEY_USE
            )
    }
}

impl LogSettings {
    /// Whether going from `self` to `new` logs less (no item events where
    /// there were) or keeps entries for a shorter time. A reduction is only
    /// made with the master password, and only applied on a device after
    /// its user confirmed it there: someone with the vault key could
    /// otherwise blind or erase every device's log by syncing a setting.
    pub fn reduced_by(&self, new: &LogSettings) -> bool {
        (self.full_detail && !new.full_detail) || new.keep_days < self.keep_days
    }

    /// What a device applies of a synced setting without asking: in each
    /// dimension the more detailed and the longer of the two.
    pub fn without_reductions(&self, synced: &LogSettings) -> LogSettings {
        LogSettings {
            version: 1,
            full_detail: self.full_detail || synced.full_detail,
            keep_days: self.keep_days.max(synced.keep_days),
        }
    }
}

/// The `extra` of a "settings changed" entry for the log's own settings:
/// [`setting_hash`] of [`SETTINGS_NAME`], then the old and the new values,
/// each `u8 full_detail || u16 LE keep_days`.
pub fn settings_change_extra(old: &LogSettings, new: &LogSettings) -> Vec<u8> {
    let mut v = setting_hash(SETTINGS_NAME).to_vec();
    for s in [old, new] {
        v.push(u8::from(s.full_detail));
        v.extend_from_slice(&s.keep_days.to_le_bytes());
    }
    v
}

/// The first 8 bytes of SHA-256 of a setting name, the `extra` of a
/// "settings changed" entry (3.5).
pub fn setting_hash(name: &str) -> [u8; 8] {
    let full = h(&[name.as_bytes()]);
    let mut out = [0u8; 8];
    out.copy_from_slice(&full[..8]);
    out
}

/// Per-device log budget (5): segments past it are pruned, oldest first.
pub const DEVICE_BUDGET: usize = 128 * 1024;
/// Log budget for all devices together (5).
pub const TOTAL_BUDGET: usize = 1024 * 1024;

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
        assert_eq!(v.foreign.len(), 3);
        assert!(v.entries.is_empty() && v.bad.is_empty());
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

    #[test]
    fn mirror_records_are_bound_to_device_seq_and_key() {
        let mut rng = crate::rng::OsRandom;
        let v = crate::Vault::new(&mut rng).unwrap();
        let key = DeviceKey::generate(&mut rng).unwrap();
        let (_, es) = chain_of(&key, 3);
        let mk = v.log_mirror_key(9, &key);
        let mut file = MIRROR_MAGIC.to_vec();
        for e in &es {
            file.extend(mk.seal(&mut rng, e).unwrap());
        }
        // Item ids are not in the file in the clear.
        for e in &es {
            let id = e.item.unwrap();
            assert!(!file.windows(16).any(|w| w == id));
        }
        let recs = parse_mirror(&file).records;
        assert_eq!(recs.len(), 3);
        for (i, r) in recs.iter().enumerate() {
            assert_eq!(mk.open(r, i as u64).unwrap(), es[i]);
        }
        // Another seq, another device, another vault key: refused.
        assert!(mk.open(&recs[0], 1).is_err());
        assert!(v.log_mirror_key(10, &key).open(&recs[0], 0).is_err());
        // The vault key alone does not open it: another device key's
        // secret gives another key under the same key id.
        let thief = DeviceKey::generate(&mut rng).unwrap();
        let wrong = v.log_mirror_key(9, &thief);
        assert_eq!(wrong.key_id(), mk.key_id());
        assert!(wrong.open(&recs[0], 0).is_err());
        let other = crate::Vault::new(&mut rng).unwrap().log_mirror_key(9, &key);
        assert_ne!(other.key_id(), mk.key_id());
        assert_eq!(other.open(&recs[0], 0), Err(Error::DifferentKey));
        // A torn last record is left out; a wrong magic has none.
        let torn = parse_mirror(&file[..file.len() - 3]);
        assert_eq!(torn.records.len(), 2);
        assert!(torn.trailing > 0 && !torn.bad_magic);
        let junk = parse_mirror(&file[1..]);
        assert!(junk.records.is_empty() && junk.bad_magic);
        assert!(!parse_mirror(b"").bad_magic);
        let mut flip = file.clone();
        let n = flip.len();
        flip[n - 1] ^= 1;
        assert!(mk.open(&parse_mirror(&flip).records[2], 2).is_err());
    }

    #[test]
    fn pending_file_keeps_the_newest_and_counts_the_dropped() {
        let mut f = PendingFile::default();
        for i in 0..(MAX_PENDING + 5) {
            f.push(vec![1, (i % 251) as u8]);
        }
        assert_eq!(f.notes.len(), MAX_PENDING);
        assert_eq!(f.dropped, 5);
        let back = PendingFile::parse(&f.to_bytes());
        assert_eq!(back, f);
        // Torn tail and junk.
        let b = f.to_bytes();
        assert_eq!(
            PendingFile::parse(&b[..b.len() - 1]).notes.len(),
            MAX_PENDING - 1
        );
        assert_eq!(PendingFile::parse(b"junk"), PendingFile::default());
        f.push(vec![0; MAX_SIGNED_NOTE + 1]);
        assert_eq!(f.dropped, 5);
    }

    #[test]
    fn pending_notes_fold_in_marked_with_their_time() {
        let key = DeviceKey::generate(&mut crate::rng::OsRandom).unwrap();
        let mut c = Chain::start(VID, 9, &key.public().fingerprint());
        let n = PendingNote {
            time: 77,
            event: event::UNLOCK_FAILED,
            ok: false,
            extra: vec![factor::PASSWORD],
        };
        let e = c.append_pending(&n).unwrap();
        assert_eq!(e.time, 77);
        assert!(e.item.is_none() && e.vault.is_none());
        assert!(recorded_while_locked(&e));
        assert_eq!(&e.extra[2..], &[factor::PASSWORD]);
        let bad = PendingNote {
            event: event::FILL,
            ..n
        };
        assert!(c.append_pending(&bad).is_err());
    }

    #[test]
    fn settings_refuse_odd_values() {
        let d = LogSettings::default();
        assert!(d.full_detail && d.keep_days == 90);
        let s = LogSettings {
            version: 1,
            full_detail: false,
            keep_days: 30,
        };
        assert_eq!(LogSettings::from_setting(s.to_setting().as_deref()), s);
        let odd = LogSettings { keep_days: 1, ..s };
        assert!(odd.to_setting().is_none());
        assert_eq!(
            LogSettings::from_setting(Some(&crate::format::encode(&odd))),
            d
        );
        assert_eq!(LogSettings::from_setting(Some(b"x")), d);
        assert!(!s.logs(event::FILL) && s.logs(event::UNLOCK) && d.logs(event::FILL));
    }

    #[test]
    fn verification_stops_after_repeated_bad_signatures_and_at_the_budget() {
        let key = DeviceKey::generate(&mut crate::rng::OsRandom).unwrap();
        let (_, es) = chain_of(&key, 20);
        let mut segs: Vec<LogSegment> = (0..20)
            .map(|i| LogSegment::seal(&key, &VID, 9, i as u64, es[i..i + 1].to_vec()).unwrap())
            .collect();
        for s in segs.iter_mut().take(15) {
            s.sig[0] ^= 1;
        }
        let keys = [key.public()];
        let v = verify_device_log(&VID, 9, segs.clone(), &keys);
        assert_eq!(v.bad.len(), MAX_BAD);
        assert_eq!(v.unchecked.len(), 20 - MAX_BAD);
        assert!(v.entries.is_empty());
        let v = verify_device_log_bounded(&VID, 9, segs[15..].to_vec(), &keys, 2);
        assert_eq!((v.entries.len(), v.unchecked.len()), (2, 3));
    }

    #[test]
    fn a_chain_at_the_end_of_seq_refuses_rather_than_wraps() {
        let mut c = Chain::start(VID, 9, &[1; 32]);
        c.next_seq = u64::MAX;
        assert!(c.append(1, event::LOCK, true, None, None, "", b"").is_err());
        assert_eq!(c.next_seq, u64::MAX);
    }

    #[test]
    fn reductions_are_told_apart_from_increases() {
        let d = LogSettings::default();
        let less = LogSettings {
            full_detail: false,
            ..d
        };
        let shorter = LogSettings { keep_days: 30, ..d };
        let longer = LogSettings {
            keep_days: 365,
            ..d
        };
        assert!(d.reduced_by(&less) && d.reduced_by(&shorter) && !d.reduced_by(&longer));
        assert!(!d.reduced_by(&d));
        let mixed = LogSettings {
            full_detail: false,
            keep_days: 365,
            ..d
        };
        let applied = d.without_reductions(&mixed);
        assert!(applied.full_detail && applied.keep_days == 365);
        assert_eq!(settings_change_extra(&d, &less).len(), 14);
    }
}
