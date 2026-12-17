# Activity log (hash-chained, signed, synced)

Status: **Built** except travel-collection handling, *Clear history* and
key history in the registry (section 11). Index and shared building
blocks: [README.md](README.md).

Each device keeps a log of what was done with the vault on it: unlocks
(and failed attempts), item opens, fills, exports and other sensitive
actions. Entries form a hash chain per device and are signed with that
device's key, so a gap, an edit or a reordering shows. The log is stored
encrypted inside the vault and synced, so every device of the person can
see what every other device did.

## 1. What exists today

`vaultd` appends `time<TAB>event<TAB>who<TAB>ok` to `<state>/activity.log`
(about 2,000 lines, not integrity protected, not synced; docs/vaultd.md).
`vault activity` reads it. This design keeps that file as a short local
diagnostic tail and adds the synced, tamper-evident log.

## 2. User-visible behaviour

- Settings → **Activity** (and `vault activity --all-devices`): a merged
  timeline of all devices, newest first, with device name, event, item
  title (resolved now, from the item id), client name, result.
- Each device's chain shows a status: **intact**, **gap** (entries missing
  between two segments), **unsigned tail** (the newest part not yet signed
  because the device has not synced), or **broken** (a signature or hash
  does not check). Broken and gap are red, with an explanation.
- Filters: device, event kind, item, date.
- Privacy settings (synced): *Detail* = "full" (default: events with item
  ids) or "unlocks only"; *Keep* = 30, 90 (default) or 365 days. Changing
  detail does not rewrite old entries; *Clear history* deletes segments
  (shown as a gap, with the clear itself logged).
- Export (`vault activity --export FILE.json`) for an investigation, with
  the chain and signatures, verifiable with `vault activity --verify FILE`.

## 3. Data formats

### 3.1 Entry (canonical postcard, at most 512 bytes)

```rust
struct LogEntry {
    seq: u64,                 // per device, from 0, +1 per entry, never reused
    time: u64,                // Unix seconds, device clock
    event: u16,               // table 3.5
    ok: bool,
    item: Option<[u8; 16]>,   // item id, only with detail = full
    vault: Option<[u8; 16]>,  // collection vault_id when the item is in one
    client: String,           // paired client name or program, <= 64 bytes
    extra: Vec<u8>,           // event-specific, <= 128 bytes (e.g. factor kind)
    prev: [u8; 32],           // hash of the previous entry (genesis for seq 0)
}
entry_hash(e) = SHA-256("vault/log-entry/v1" || vault_id || u64(device_id) || postcard(e))
genesis       = SHA-256("vault/log-genesis/v1" || vault_id || u64(device_id) || device_fp)
```

No URLs, page origins, usernames or titles are stored: the item id is
enough to resolve the title on display, and a deleted item then shows as
"deleted item".

### 3.2 Segment (one hidden system record per device per segment)

Stored as an item record (format.md 5) with item schema byte `0x04`
("system record", README B5). Item id
`SHA-256("vault/log-segment-id/v1" || vault_id || u64(device_id) || u64(segment_no))[0..16]`,
so every device knows where to look and no two devices write the same
record (no merge conflicts).

```rust
// item payload: 0x04 || postcard(SystemRecord::LogSegment(LogSegment))
struct LogSegment {
    version: u8,              // 1
    device_id: u64,
    device_fp: [u8; 32],      // the key that signed it
    segment_no: u64,
    first_seq: u64,
    entries: Vec<LogEntry>,   // 1..=256
    head: [u8; 32],           // entry_hash of the last entry
    sig: Vec<u8>,             // device key, context secret-vault/log/v1,
                              // over postcard(all fields above except entries) — head commits to them
}
```

A segment is sealed (no more appends) at 256 entries or 24 hours. The open
segment is re-signed and written **with the vault's next content write**, at
lock, or after 6 hours, whichever comes first. Log entries never cause a
write on their own sooner than that: every write uploads the whole file, so
writing on each read would cost bandwidth and the server's 60-saves-a-minute
budget, and would tell the server **when** items are read.

### 3.3 Device checkpoint (local)

`vaultd` state file `log-head`: `(segment_no, seq, head)` of this device's
newest entry. Used to detect that its own newest entries were rolled back
by a stale synced copy.

### 3.4 Local files between writes

Two local files, both in `vaultd`'s state directory, neither synced:

**`log-mirror`: entries made while unlocked, not yet in the vault.** They
can name items, so they are **encrypted** under a key that exists only while
the vault is unlocked:

```
mirror_key = HKDF(vault_key, salt = vault_id, info = "vault/log-mirror/v1" || u64(device_id))
file       = "VLOGM\0\0\x01" || records...
record     = u32 LE len || key_id[16] || nonce[24] || commit[32] || AEAD(K_enc(mirror_key), nonce,
             postcard(LogEntry), aad = "vault/log-mirror/v1" || u64(device_id) || u64(seq))
```

Each record is under the vault key current when it was written; a
`key_id` (format.md retired keys) in front of the nonce lets the next unlock
open records written before a rotation made elsewhere. Append-only: each
entry adds one record; the file is truncated once its
entries are in a written segment, and deleted on a vault key rotation after
being folded in (a rotation re-derives `mirror_key`). While locked, the file
is opaque: someone with the disk sees how many records and when the file
changed, not what they say. After a crash, the next unlock decrypts it and
appends the entries to the chain.

**`log-pending`: notes made while locked.** Unlock attempts and panic
receipts happen while the vault is locked, when no vault-derived key
exists. These notes carry **no item ids and no collection ids**, only
`PendingNote { time, event, ok, extra }` with `extra` limited to the factor
kind or the panic issuer and counter. Each line is signed with the
**standby key** (context `secret-vault/log-pending/v1`) for integrity; the
contents are what an observer of the lock screen could see anyway. They are
moved into the chain at the next successful unlock (keeping their original
times, `extra` marking them as "recorded while locked"). At most 1,000
pending notes; older ones are dropped with a "pending notes dropped" entry.

### 3.5 Events

| Code | Event | `extra` |
| --- | --- | --- |
| 1 | unlock | factor kind byte(s) |
| 2 | unlock failed | factor kind |
| 3 | lock / auto-lock | reason (idle, suspend, panic, manual) |
| 10 | item opened (secret fields revealed or sent to a client) | field kind |
| 11 | fill (browser, phone autofill) | — |
| 12 | TOTP code read | — |
| 13 | SSH / OpenPGP / passkey use | key kind |
| 20 | export (vault, key, CSV) | format |
| 21 | emergency sheet / recovery code made | — |
| 30 | slot added / removed / revoke | slot kind |
| 31 | device enrolled / revoked | device id |
| 32 | share released (holder side), emergency allowed/refused | grant or set id |
| 33 | travel mode on / off | collection count |
| 34 | panic sent / received | issuer, counter |
| 40 | settings changed (cloud, sharing, health) | setting name hash (first 8 bytes) |
| 50 | log cleared / pending dropped | count |

## 4. Keys and labels

| Use | Key / function | Label |
| --- | --- | --- |
| Entry hash, genesis, segment id | SHA-256 | `vault/log-entry/v1`, `vault/log-genesis/v1`, `vault/log-segment-id/v1` |
| Segment signature | device key (device-management.md 3.1) | context `secret-vault/log/v1` |
| Pending note signature | standby key | context `secret-vault/log-pending/v1` |
| Local mirror encryption | `HKDF(vault_key, salt = vault_id, info = label || u64(device_id))`, commitment AEAD | `vault/log-mirror/v1` |
| Confidentiality | the vault's normal item encryption (format.md 5) | existing |

## 5. Protocol

- **Append**: build the entry with `prev = head`, push to the open segment,
  update `log-head`, and append the entry to the encrypted `log-mirror`
  (3.4), so a crash before the next write loses nothing and nothing about
  items is left readable on disk while locked. Items in a **travel collection** are logged without
  `item` and `vault` (event and time only), so a device in travel mode does
  not hold a list of when each hidden item was used. Reading an item never blocks on the log write; a failed write is
  retried and a "log write failed" banner shows after 3 failures.
- **Seal**: at 256 entries or 24 h, sign and start a new segment.
- **Prune**: at unlock, delete segments whose newest entry is older than
  *Keep*, oldest first, or while the device's total log exceeds 128 KiB.
  The oldest kept segment's first entry's `prev` then points at a hash that
  is no longer stored; the viewer shows "history starts here (pruned)" rather
  than a gap, because pruning happens only at the old end.
- **Verify** (viewer, export verifier): per device, sort segments by
  `segment_no`; check signature against the registry key valid at the time
  (a device that rotated its keys has `key_epoch` changes: each segment
  names its `device_fp`, which must be one the registry lists for that
  device, current or previous); check each entry's hash chain and `seq`
  continuity; consecutive segments must link (`first entry.prev = previous
  head`). Report gaps by `seq` ranges.
- **Rollback check**: if the synced log of this device has a lower `seq`
  than `log-head`, write an entry "own log rolled back from N to M" and show
  a warning (a stale copy was merged over newer data, or someone deleted
  segments).

Total size: 256 entries × at most 512 bytes = 128 KiB per segment worst
case, typically about 60 bytes per entry (15 KiB per segment). Budget 128
KiB per device and 1 MiB for all devices together (the server limit is 4
MiB per file; the vault's own data needs the rest). When the total is over
budget, the oldest segments of the device with the most log data are pruned
first.

## 6. Compatibility with older versions

- Segments use item schema byte `0x04`. Older versions fail to decode them
  and **skip** them in every listing (`vaultd` `summaries`: `let Ok(it) =
  self.item(&id) else { continue }`), and keep the records unchanged through
  merges, writes and revokes, since records are copied as is and re-keyed at
  the byte level (format.md 5.1, 6.4). This must be confirmed by a test with
  the current release's binary before shipping (slice 1).
- Older versions do not add entries. Their unlocks and reads on that device
  are missing from the synced log; the viewer marks such a device "older
  version: not logging".
- The local `activity.log` stays as is.

## 7. Threat model

| Actor | Attack | Protection | Residual risk |
| --- | --- | --- | --- |
| A7 server / A5 file tamperer | Read the log | Encrypted with the vault | Size of the file grows with log (padded buckets hide most of it) |
| A5 / A7 | Edit, reorder or delete entries | Needs the vault key; even then, signatures and chain | Deleting whole newest segments of a device that is gone is only visible as a missing tail |
| Someone with the vault key (A3/A4 elsewhere, a person who knows the password) | Forge entries of device D | Needs D's device key, which is only on D | They can delete D's segments (shows as a gap or rollback) or add entries under a device they enrol (shows as a new device) |
| Malware on D with D unlocked (A4) | Rewrite D's own history | Out of scope; other devices that already synced D's earlier segments show the conflict (their copy has a different head for the same `seq`) | Rewrites before the first sync |
| Thief of a powered-off D (A1) | Forge pending notes | Standby key needed; on hardware-sealed platforms the seed needs D's hardware | Platforms without hardware sealing: fake "failed unlock" notes |
| Curious other user of the same account | Learn habits | Only the person's own devices can read; detail and retention settings | The person themselves sees everything; shared collection members do **not** see each other's logs (logs live in each person's own vault) |
| Thief of a locked or powered-off D (A1) | Reads which items were opened recently from local files | `log-mirror` is encrypted under a vault-derived key; `log-pending` holds no item or collection ids | Number and timing of records |
| A6 quantum | Forge segments later | ML-DSA-65 + Ed25519 | None known |

Tamper **evidence**, not prevention: the log shows when something is off; it
cannot stop someone with the vault key from deleting it.

## 8. Quantum safety

Entries are encrypted with the vault's symmetric scheme; hashes are
SHA-256; signatures are ML-DSA-65 + Ed25519 with both halves required.
Nothing relies on classical public-key cryptography alone.

## 9. Failure and recovery cases

| Case | Behaviour |
| --- | --- |
| Device state wiped (`log-head` gone) | New genesis is not possible (it is fixed by device id and key); the device starts at the next `seq` it finds in the synced log, logging "log head restored from sync" |
| Device key rotated (travel mode) | New segments name the new `device_fp`; old ones stay verifiable with the old key, kept in the registry's history list (device-management.md 3.3 gains `previous_keys`, the last 4) |
| Vault file near the size limit | Prune as in 5; if still over, stop logging item events and log only unlocks, with a banner |
| Clock jumps | Times are shown as recorded; `seq` is the order |
| Two devices with the same device id (cloned disk image) | Two chains under one id collide: the verifier reports "broken"; the fix is to re-enrol one device (new id) |

## 10. Tests

- Vectors: genesis, entry hash, segment signature for fixed inputs.
- Chain verification: delete an entry, swap two, change a byte, drop a
  middle segment (gap), drop the newest (rollback, with `log-head`), pruning
  at the old end (no warning).
- Older-version test: a vault with log segments opened, edited and revoked
  by the current release's `vaultd`; segments still present and verifiable
  afterwards.
- Size budget: synthetic 32 devices at the cap; file stays under 4 MiB.
- Pending notes: failed unlocks while locked appear in the chain after
  unlock with original times; forged note without the standby key refused;
  the note type cannot carry an item or collection id (encoder test).
- Mirror: entries written, process killed before the vault write, entries
  recovered at the next unlock; the file contains none of the item ids in
  the clear (byte search); a record from another device id or another `seq`
  fails its AAD; a key rotation folds and re-keys it.
- Fuzz the segment decoder.

## 11. Implementation plan

> **Built:** slice 1 (system records, PR #177), slice 2 (the log core,
> `crates/vault-core/src/actlog.rs`, format.md 8.6, fuzz target
> `signed_records`) and slice 3: `vaultd` (`crates/vaultd/src/actlog.rs`,
> `crates/vaultd/src/daemon/activity.rs`) appends unlock (with the factor
> kind), failed-unlock, lock, read, fill, export, unlock-method and
> settings events; keeps the encrypted `log-mirror` and the standby-signed
> `log-pending` notes and folds both in at unlock; writes the open segment
> with the next write, at lock and after 6 hours; seals at 256 entries or
> 24 hours (putting the segment first); checks `log-head` for rollback;
> prunes at unlock; applies the synced *Detail* and *Keep* settings; and
> checks other devices' segments with the key in their signed registry
> record. Slice 4: `vault activity --all-devices/--export/--verify`,
> `vault activity --settings/--detail/--keep`, and the desktop **Activity**
> page (`crates/vault-gui/src/app/activity.rs`).
>
> **Not built yet:** travel-collection handling (5 "Append"; the `vault`
> field is never filled yet, so nothing names a collection); *Clear
> history*; the "log write failed" banner and the size-limit fallback (9,
> "Vault file near the size limit"); the registry's `previous_keys`
> (9, "Device key rotated"), so a device's segments signed with an earlier
> key show as unverified, not intact; phone viewers.
>
> **Decisions made while building** (to confirm): *Unlocks only* drops
> item events (codes 10 to 13) and strips the item from every other
> entry; other events are still logged. Lowering detail or retention needs
> a full unlock method (the master password), and a lower setting synced
> from another device is applied on a device only once its user confirms
> it there; until then the more detailed, longer setting stays, and every
> device that applies a change logs the old and new values. Pruning by
> *Keep* and the 128 KiB device budget applies to every device's segments
> that verify, from the old end, never a device's newest *verified*
> segment; segments that do not verify are never pruned but are stepped
> over, so forged bulk can still take up room (residual). A device never
> reuses a segment id or a seq: after a key change it numbers above every
> filed record and carries on from `log-head`; after a rollback it starts
> a new segment from `log-head` (format.md 8.6). Other devices' logs are
> checked with the key in their registry record, which is trust on first
> use, so they show as "chain intact", never "intact". Signature checks are
> bounded per device and in all, and stop for a device after 8 bad ones.
> The mirror key mixes in a secret derived from the device key. Failed
> unlocks counted as wrong guesses are logged (while locked as pending
> notes, which are only removed once checked and mirrored); pairing with a
> factor logs an unlock; locks log their reason (idle, suspend or screen
> lock, by hand, `vaultd` stopped; no panic lock is received yet). The
> `extra` encodings are in format.md 8.6.


1. **System record schema** — `crates/vault-core/src/item.rs`: schema byte
   `0x04` with `enum SystemRecord { LogSegment(..) }`, never returned as an
   `ItemData`; `vaultd` listings skip it; older-binary compatibility test
   (README B5).
2. **Log core** — `crates/vault-core/src/actlog.rs` (new): entry, segment,
   chain verification; vectors.
3. **vaultd logging** — `crates/vaultd/src/store.rs` (`log-head`,
   `log-pending`), `daemon.rs` (append at each existing `log_activity`
   call, seal, prune, rollback check).
4. **Viewer** — IPC `ActivityAll`, `vault activity --all-devices`,
   `--export`, `--verify` (`crates/vault-cli/src/main.rs`); desktop page
   (`crates/vault-gui/src/app/activity.rs`, new); phones later.

## 12. Open questions

- Should **fills** be logged with full detail by default? They are the most
  frequent events and reveal which sites the person uses (to anyone who can
  open the vault, who can see the logins anyway).
- 90 days default retention: right balance?
- Should the log also be kept **outside** the vault (for example on the
  server, append-only, sealed to the person's devices) so that someone with
  the vault key cannot delete it? This moves trust to the server.

Decided (README.md): fills recorded by default; 90 days.
