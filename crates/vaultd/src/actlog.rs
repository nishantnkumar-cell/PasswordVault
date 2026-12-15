//! The tamper-evident activity log, daemon side (docs/design/activity-log.md
//! 3.2, 3.3, 5): this device's chain and open segment, written into the
//! vault as a system record with the vault's next write.
//!
//! Not built yet: the encrypted `log-mirror`, the signed `log-pending`
//! notes made while locked, the 6-hour write, pruning and the detail and
//! retention settings.

use vault_core::actlog::{Chain, LogEntry, LogSegment, MAX_ENTRIES, SEAL_AFTER, event, segment_id};
use vault_core::device::DeviceKey;
use vault_core::{ItemId, SecureRandom, Vault};

/// This device's newest entry as of the last write, kept in the state
/// directory (3.3): `segment_no`, next `seq`, head hash.
#[derive(serde::Serialize, serde::Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct LogHead {
    pub segment_no: u64,
    pub next_seq: u64,
    pub head: [u8; 32],
}

/// Name of the checkpoint file in the state directory.
pub const HEAD_FILE: &str = "log-head";

pub struct LogState {
    chain: Chain,
    /// The key's fingerprint, named in every segment.
    fp: [u8; 32],
    segment_no: u64,
    /// Entries of the open segment.
    entries: Vec<LogEntry>,
    /// When the open segment's first entry was made.
    started: u64,
    /// Entries not yet put into the vault.
    dirty: bool,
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
        _ => return None,
    })
}

impl LogState {
    /// Take up this device's chain from the segments already in the vault
    /// (the newest one carries on if it is still open), or start at genesis.
    /// Returns the state and, if the vault holds fewer entries than the
    /// checkpoint says were written, the `(was, now)` seq of the rollback.
    pub fn open(
        v: &Vault,
        device_id: u64,
        key: &DeviceKey,
        head: Option<LogHead>,
        now: u64,
    ) -> (LogState, Option<(u64, u64)>) {
        let vault_id = v.vault_id();
        let fp = key.public().fingerprint();
        let mut newest: Option<LogSegment> = None;
        let mut n = 0;
        // Segments are numbered from 0 and may have been pruned at the old
        // end, so walk from 0 and stop at the first run of misses.
        let mut misses = 0;
        while misses < 8 {
            let id = segment_id(&vault_id, device_id, n);
            match v
                .get_item(&id)
                .ok()
                .and_then(|b| LogSegment::from_record(&b).ok())
            {
                Some(s) if s.device_id == device_id => {
                    misses = 0;
                    newest = Some(s);
                }
                _ => misses += 1,
            }
            n += 1;
        }
        let mut st = LogState {
            chain: Chain::start(vault_id, device_id, &fp),
            fp,
            segment_no: 0,
            entries: Vec::new(),
            started: now,
            dirty: false,
        };
        let mut rolled = None;
        if let Some(s) = newest {
            let next = s.first_seq + s.entries.len() as u64;
            st.chain.next_seq = next;
            st.chain.head = s.head;
            let age = now.saturating_sub(s.entries[0].time);
            if s.entries.len() < MAX_ENTRIES && age < SEAL_AFTER && s.device_fp == fp {
                st.segment_no = s.segment_no;
                st.started = s.entries[0].time;
                st.entries = s.entries;
            } else {
                st.segment_no = s.segment_no + 1;
            }
        }
        if let Some(h) = head
            && h.next_seq > st.chain.next_seq
        {
            rolled = Some((h.next_seq, st.chain.next_seq));
        }
        (st, rolled)
    }

    /// Add an entry. A full open segment is sealed first; it goes into the
    /// vault with the next write.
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
    ) {
        if self.entries.len() >= MAX_ENTRIES {
            self.put(v, rng, key);
            self.segment_no += 1;
            self.entries.clear();
        }
        if self.entries.is_empty() {
            self.started = time;
        }
        if let Ok(e) = self
            .chain
            .append(time, event, ok, item, vault, client, extra)
        {
            self.entries.push(e);
            self.dirty = true;
        }
    }

    /// Whether there are entries the vault does not hold yet.
    pub fn dirty(&self) -> bool {
        self.dirty
    }

    /// Sign the open segment and put it in the (in-memory) vault, to be
    /// written by the save that follows. Seals it if it is 24 hours old.
    pub fn put(&mut self, v: &mut Vault, rng: &mut dyn SecureRandom, key: &DeviceKey) {
        if self.entries.is_empty() {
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

    /// Seal the open segment if it has reached its age.
    pub fn roll_if_old(&mut self, now: u64) {
        if !self.entries.is_empty() && now.saturating_sub(self.started) >= SEAL_AFTER {
            self.segment_no += 1;
            self.entries.clear();
        }
    }

    /// The checkpoint to keep after a write.
    pub fn head(&self) -> LogHead {
        LogHead {
            segment_no: self.segment_no,
            next_seq: self.chain.next_seq,
            head: self.chain.head,
        }
    }

    /// The device key fingerprint segments name.
    pub fn fingerprint(&self) -> [u8; 32] {
        self.fp
    }
}
