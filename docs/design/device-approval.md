# Device approval

Status: **Designed, not built** (2026-12-17). Design only: no code in this
change. Replaces the trust parts of [device-management.md](device-management.md)
(3.3 "known gap", 4.5, the `device-revoked/` and `device-decision/` records
and the `revocation-keys` pin file of the unmerged `device-revoke` branch).
Keeps device keys (3.1, 3.2), the descriptive registry record and the revoke
steps 3 to 11 of 4.2. Index and shared building blocks: [README.md](README.md).

## 1. Problem

The device registry is a set of self-signed records in synced settings,
trusted on first sight. Settings merge by an unauthenticated `stamp`
(format.md 5.2). So anyone who holds the **vault key** (any device that has
ever unlocked, including a stolen one, or anyone with the file and the
password) can file a record under a new id, replace a record, or out-stamp
a record. The `device-revoke` branch built revoke on top of that and failed
two security reviews:

| # | Attack on the branch | Root cause |
| --- | --- | --- |
| R1 | Forged maximum epochs block later revocations | Ordering by numbers the attacker writes |
| R2 | Record floods past the caps | Caps counted over records anyone with the vault key can add |
| R3 | Key swap under an honest device id | Trust keyed by id, key pinned on first sight |
| R4 | Fake ids used to set epochs, start disputes, keep server mailbox access | Any self-signed record counts as a device |
| R5 | Pin-file poisoning | The local pin was filled from synced data |

The fix is not a better rule for the same data. It is a **trust anchor
that the vault key does not give**, and a trust state that is a pure
function of a grow-only set of signed records, so ordering, stamps and
first sight never matter.

## 2. Decisions

1. **Root key from the recovery code.** A hybrid signing key (ML-DSA-65 +
   Ed25519) is derived from the 32-byte recovery secret. It is never stored;
   it exists in memory only while the user has typed the code. The vault key
   does not give it, so a stolen device does not have it.
2. **Every device is admitted** by the root or by an admitted device, with a
   signed admission over the new device's key fingerprint. Trust is keyed by
   **key fingerprint**, never by device id.
3. **Local anchor pin.** Each device pins the root fingerprint only by a
   local act of the user: typing the recovery code on it, or comparing a
   safety code with an already anchored device. Nothing synced ever writes
   the pin.
4. **Trust records are a grow-only set**, content-addressed, merged by union.
   A device's state is the **grounded labelling** (section 5) of that set:
   unique, order-free, no epochs.
5. **Root decisions are final** and cannot be contested by any device. A
   lost device is revoked with the recovery code by default; a revoke signed
   only by a device is offered and can be contested.
6. **Revoking a device removes everything it approved** (they become
   unapproved) and voids every record it signed, unless the revoker upholds
   it.
7. **Approval controls authority, not reading.** A device with the file and
   the password can read the vault, approved or not. Approval decides who
   may approve, revoke, send obeyed panic locks, receive travel collections
   and keep server access through a revoke. Cutting off reading is the
   rotation and password change of the revoke flow.

## 3. Keys and formats

### 3.1 Root key

```
root_seed  = HKDF(ikm = recovery_secret, salt = vault_id, info = "vault/root/v1")
root key   = Identity-style derivation, prefix "vault/root/v1/", names "mldsa", "ed25519"
RootPublic = { mldsa: 1952, ed25519: 32 }
root_fp    = SHA-256("vault/root-fp/v1" || postcard(RootPublic))
```

Deterministic, so nothing is stored that an attacker could delete or
replace, and a code rebuilt by split recovery gives the same root. The
recovery secret is 256 random bits (format.md 7), so no stretching is
needed. `vaultd` zeroizes the seed after each root signature.

A vault may have several recovery slots (every emergency sheet makes one).
Only codes in the **root set** are roots: the anchor's code, plus codes
added by a `RootChange` signed by a current root (making a new sheet asks
for the current code once; without it, the new code unlocks but cannot
approve or revoke, and the app says so).

### 3.2 Trust records

Setting `trust/<32 hex of SHA-256(value)[0..16]>`, value =
`postcard(TrustRecord)`. The name is the hash of the value, so a name can
never hold two different valid values.

```rust
struct TrustRecord {
    version: u8,                  // 1
    vault_id: [u8; 16],
    body: TrustBody,
    signer: Signer,               // Root(root_fp) | Device(device_fp)
    sig: Vec<u8>,                 // ML-DSA-65 || Ed25519 over "vault/signed/v1"-framed
                                  // postcard(version, vault_id, body, signer), context per kind
}

enum TrustBody {
    // Self-signed by the new key. Carries the public keys once.
    Request  { device_id: u64, device_pub: Vec<u8>, standby_pub: Vec<u8>,
               name: String, platform: u8, at: u64 },           // context secret-vault/trust-request/v1
    // Approver says: this key belongs to this vault's owner.
    Admit    { request: [u8; 32], device_fp: [u8; 32], device_id: u64,
               method: u8, at: u64 },                           // context secret-vault/trust-admit/v1
               // method: 1 safety code, 2 recovery code on the new device,
               //         3 join link (cloud), 4 migration
    // A device's own new key (travel mode, re-seal): signed by the old key,
    // the new key's Request signed by the new key.
    Rekey    { old_fp: [u8; 32], request: [u8; 32] },           // context secret-vault/trust-rekey/v1
    // Device-signed revocation; may name several targets and uphold records.
    Revoke   { targets: Vec<[u8; 32]>, upholds: Vec<[u8; 32]>,
               reason: u8, at: u64 },                           // context secret-vault/trust-revoke/v1
    // A device leaves by itself (retire). Always final.
    Leave    { at: u64 },                                       // context secret-vault/trust-leave/v1
    // Root only.
    Root     { seq: u32, admit: Vec<[u8; 32]>, revoke: Vec<[u8; 32]>,
               keep: Vec<[u8; 32]>, void: Vec<[u8; 32]>,        // record hashes upheld / ignored
               at: u64 },                                       // context secret-vault/trust-root/v1
    RootChange { seq: u32, add: Vec<Vec<u8>>, remove: Vec<[u8; 32]> }, // context secret-vault/trust-root/v1
}
```

`at` is display only; no rule reads it. `seq` orders only root records, and
only the root can write it. `upholds`, `keep` and `void` name record hashes.
Bounds: `targets`, `admit`, `revoke`, `keep`, `void`, `upholds` at most 64 each;
`seq` below 2^32; a value at most 16 KiB (a Request is about 8.8 KB, an
Admit about 3.5 KB). A record whose `vault_id` differs, whose signer is not
the kind its body allows, or that does not verify, is dropped on read and
never stored.

### 3.3 Registry record (kept)

`device/<16 hex id>` (format.md 8.4) stays for what changes: name,
`last_seen`, `cloud_device`, `local_slots`. It is read only when its key's
fingerprint is an **approved** key for that id; otherwise it is ignored.
Two approved keys may claim one id (an attacker's admission): both are
listed as separate devices with their approver, and neither displaces the
other. The record merge prefers a value signed by an approved key over any
other, then the existing `(stamp, device, value)` rule.

### 3.4 Local state (per device, never synced)

| File | Content | Written |
| --- | --- | --- |
| `trust-anchor` | `vault_id`, initial `root_fp`, sealed like `standby-key` (device-management 3.2) | Only by anchoring (6.1) or an approval handshake (6.2) on this device |
| `trust-records` | Every valid trust record this device has seen | Union on every merge; never shrinks except by the cap rule (5.3) |
| `trust-state` | Cached labels and approved standby keys, with the hash of the record set and anchor they came from | Recomputed whenever that hash changes; never read as input |

The mirror means a device never forgets a record it once verified: a copy
that withholds a root revocation cannot undo it on a device that saw it.

## 4. Merge

- `trust/*` settings merge by **union**. For one name, a value that parses,
  hashes to its name and verifies beats any other value, including a
  removal (empty) with a higher stamp. Two valid values cannot differ.
- Before writing, `vaultd` adds every record in `trust-records` that the
  body lacks (subject to 5.3), so an older version or an attacker deleting a
  record is repaired by the next write of any new device.
- Folder sync conflict copies are merged by format.md 5.1 as today; union is
  commutative, associative and idempotent, so any order and any partition of
  offline devices reach the same set once they have all exchanged copies,
  and the labelling (5) is a function of the set and the root set only.

## 5. Trust state

### 5.1 Inputs

The valid record set S and the pinned anchor. The **root set** starts with
the anchor's `root_fp`; `RootChange` records apply in `seq` order, each
valid only if signed by a member of the root set at that point. Two root
records with one `seq` and different content (only a code holder can do
that) are both applied in hash order and a banner shows.

### 5.2 Labelling

Each device key fingerprint `k` that a Request or a root `admit` names gets a label IN,
OUT or UNDEC. Root first:

- `Root` records, latest `seq` per key wins: `revoke` → OUT, fixed. `admit`
  → the root is an approver of `k`. `void` → those records are ignored.
- `Leave` signed by `k` → OUT, fixed.
- A device that breaks a cap (5.3) → OUT, fixed.

The rest is the **grounded labelling** of an attack-and-support graph, where
approvers of `k` are the signers of `Admit` and `Rekey` records for `k`
(root counts as IN), and revokers of `k` are the signers of `Revoke` records
naming `k`. Start with every unfixed key UNDEC and repeat until nothing
changes:

- `k` becomes **OUT** if some revoker of `k` is IN, or every approver of
  `k` is OUT (no approver at all: OUT).
- `k` becomes **IN** if every revoker of `k` is OUT and some approver is IN.

Labels only move away from UNDEC, so this ends and the result is unique.
A record named in an `upholds` list or a root `keep` list counts as if its
upholder had also signed it, so it survives its signer turning OUT (an OUT
signer's own records attack and support nothing). What the labels mean:

| Label | Meaning | Panic locks from it | Approve, revoke | Travel, standby cache | Server access in a revoke |
| --- | --- | --- | --- | --- | --- |
| IN | Approved | Obeyed | Yes | Yes | Kept |
| UNDEC | **Disputed** (it and another device revoke each other, directly or through devices they approved) | Obeyed | Its records count only as UNDEC | No new wrapping | Kept, flagged |
| OUT | Revoked, unapproved, or never approved | Ignored | No | No | Removed |

No rule reads a stamp, an `at`, an epoch or an arrival order (R1). An
unapproved key is OUT, so fake ids can neither revoke, nor dispute, nor
claim server access (R4). Trust is per key; another key under an honest id
is a separate, unapproved device (R3).

### 5.3 Caps

Caps count only records that the capped key signed, so an attacker cannot
push an honest device over (R2):

- Per signing key: at most 32 records; per approver: at most 16 `Admit`
  records not voided by a root. Each device keeps, per signer, only the
  **33 lowest record hashes** (lowest-k is itself a convergent merge); the
  33rd is proof of the flood, and the signer is OUT, fixed.
- At most 64 keys IN or UNDEC. Beyond that, every key without a root
  approver is treated as UNDEC with no authority, and a banner asks for the
  recovery code (a root decision clears it).
- At most 512 `trust/*` settings in a body; beyond that root records are
  kept first, then the lowest hashes. Under such a flood the vault needs the
  recovery code; honest use is about 3 records per device.

## 6. Flows

### 6.1 Anchoring (once per vault, migration from today)

On the first unlock after upgrade the app shows **Set up device approval**.
Until a device is anchored it runs as today (self-signed registry, revoke
device not available) with a banner.

1. The user types the recovery code on any device A. If the vault has no
   recovery slot, A first makes one (emergency-sheet.md flow, code typed
   back).
2. A derives the root, pins `root_fp` in `trust-anchor`, and lists every
   `device/*` record it reads: name, platform, created, last seen (own and
   server), the short safety code of its key, and whether the server knows
   its `cloud_device`. The user ticks the ones they recognise (default:
   ticked if seen in the last 90 days, never for records under a key that
   changed since A first saw that id).
3. A writes one `Root` record admitting the key fingerprint of every ticked
   device (A included). Each device writes its own `Request` (it alone holds
   its key) on its next unlock; until then its public keys are read from its
   `device/*` record, used only if they hash to the admitted fingerprint.
4. Every other device anchors on its next unlock: the user either types the
   recovery code there, or compares a safety code `SafetyCode(root_fp)`
   shown on it and on an anchored device and confirms on both. Only then is
   the pin written (R5). A device that sees a root record before it is
   anchored only shows the banner.

The `device-revoke` branch's `device-revoked/`, `device-decision/` and
`revocation-keys` were never released and are not read.

### 6.2 Approving a new device N

N joins as today (file plus password, or a join link). It makes its keys,
writes a `Request`, and is **waiting for approval** (OUT: it reads and
writes items, nothing else). Two ways to approve:

- **By an approved device A** (unlocked, with the password typed again): A
  shows "New device waiting: <name>, <platform>". Both screens show
  `SafetyCode(SHA-256("vault/approval-code/v1" || request_hash || root_fp))`,
  N computed with the root it sees in the vault, A with its pinned root. The
  user confirms the match on both. A writes `Admit` (method 1); N pins
  `root_fp`. A planted root or a swapped request gives different codes.
- **By the recovery code on N** (method 2): N derives the root, checks it is
  in the root set the vault shows, pins it and writes a root `Admit` for
  itself.

A cloud join link made by A already passes A's secret to N; it gains the
request hash round trip: N shows the code, A confirms, the ticket is
redeemed only after the `Admit` (method 3).

### 6.3 Revoking a lost device D (on B)

1. Unlock and type the **recovery code**. (Without it: 6.4.)
2. B shows: D; every device approved **only** through D (they lose approval
   and must be approved again with a fresh handshake, because their names
   are D's to write); every record D signed that is still in force (default:
   kept, e.g. D's earlier retirement of an old laptop, except D's
   revocations of devices that are otherwise approved, which default to
   void); devices waiting for
   approval (they will be signed out of the server).
3. **Password.** "D knows your master password. Anyone with D and a copy
   of the vault file made after today can open it unless you change it."
   Changing it is the default and is part of the rotation in step 5. Keeping
   it needs an explicit confirmation: the GUI shows the consequence and asks
   the user to type `keep my password`; the CLI needs `--keep-password` and
   a confirmation on a terminal, and refuses without a terminal.
4. B writes one `Root` record: `revoke: [D]`, `keep`: D's records the user
   left ticked, `admit`: none. Final: no device can contest it.
5. Then device-management.md 4.2 steps 3 to 11, with one change in step 3:
   remove every own-mailbox device whose id is not claimed by the verified
   registry record of an IN key (fake and pending ids lose access, R4), and
   step 4 rotates with the new password slot unless the user kept it.

### 6.4 Device-signed revoke and retire

- **Revoke without the code** (password plus second factor as before): B
  writes `Revoke { targets: [D], upholds }`. If D does nothing, D is OUT on
  every device. If D (or a device D approved) revokes B, both are UNDEC:
  disputed, nothing automatic, banner on every device, resolved only by a
  `Root` record. The rotation and password change still run at once: they
  protect confidentiality and need no trust decision.
- **Retire** a device you hold: it writes `Leave` (final), or another
  device revokes it as above.
- **Resolve a dispute**: recovery code; the user picks keep or revoke per
  disputed device; one `Root` record with `revoke` and `void`.

### 6.5 Rekey

A device that rotates its own seeds (travel mode) writes a new `Request` and
a `Rekey` signed by the old key. A device whose seed file is lost has no old
key and is approved again (6.2).

## 7. Attacks and what stops them

### 7.1 The `device-revoke` review findings

| # | Attack | Now |
| --- | --- | --- |
| R1 | Forged maximum epochs | No ordering field exists outside root `seq`, which only a root can sign; labels are order-free |
| R2 | Record flood | Caps count a signer's own records; lowest-k retention converges; exceeding a cap makes the flooder OUT |
| R3 | Key swap under an honest id | Trust is per key; the swapped key is unapproved, the honest key's admission is untouched |
| R4 | Fake ids set epochs, dispute, keep mailbox access | Unapproved keys are OUT: their revocations attack nothing; the revoke removes every mailbox id not claimed by an IN key |
| R5 | Pin-file poisoning | Pin written only after a local code entry or a confirmed safety code; caches are derived and carry the hash of their inputs |

### 7.2 Stolen device D with the password and the vault key

Assumption: the thief does not have the recovery code, a root-holding
security key (question 1) or the split-recovery quorum.

| D tries | Result |
| --- | --- |
| Read everything it had, and new copies it can get | Yes, until the revoke rotates the key and the password changes. Kept password: D can open any later copy it obtains (folder service still signed in on D, a backup) |
| Approve fakes before being revoked | Fakes are approved only through D; the root revocation of D makes them OUT and voids their records |
| Revoke honest devices, before or after | Undone by the root revocation of D: D is OUT, so its revocations attack nothing unless the root record keeps them (6.3 step 2 defaults to voiding D's revocations of approved devices) |
| Contest B's revoke when D is the only other device | A device-signed revoke becomes a dispute; the root revoke cannot be contested |
| Make a fake root | Devices pin only a root derived from the code typed on them or confirmed by safety code |
| Delete or out-stamp trust records | Valid beats removal; every new device re-adds from its mirror |
| Withhold a record from a device | Works only on a device that has never seen it, and only until any copy carrying it arrives |
| Flood records | Caps; D becomes OUT |
| Delete other devices' server tokens before the revoke | Possible today with the admin key it holds; the revoke replaces the admin key and the user re-joins those devices. Not prevented (question 6) |
| Panic-lock others | Obeyed until D is OUT (a lock is harmless), then ignored; rate-limited (panic-lock.md 5.3) |
| Edit or delete items, other settings | Possible until revoked, as today; snapshots and conflict copies keep history |

If the thief also has the recovery code, they are indistinguishable from
the owner; the way out is a new vault.

### 7.3 Other actors

- A file tamperer without the vault key (A5) cannot write any setting.
- A hostile server (A7) can withhold copies; it cannot sign records.
- Malware on a device while the recovery code is typed (A3/A4) gets the
  root: stated as a residual risk; the code is typed only for anchoring,
  revoking a lost device and resolving disputes.

## 8. Quantum safety

- Every trust record and the root key: ML-DSA-65 + Ed25519, both halves
  required (README B2), each kind with its own context.
- The root seed is derived with HKDF-SHA256 from a 256-bit secret; safety
  codes are SHA-256 based. No X-Wing is needed: nothing is encrypted to a
  device here. No new crates.

New labels (added to format.md 8 by the slice that builds them):
`vault/root/v1` (seed), `vault/root/v1/` (prefix), `vault/root-fp/v1`,
`vault/approval-code/v1`; contexts `secret-vault/trust-request/v1`,
`trust-admit/v1`, `trust-rekey/v1`, `trust-revoke/v1`, `trust-leave/v1`,
`trust-root/v1`.

## 9. Format changes and older versions

- No header or body layout change; `format_version` stays 1. New settings
  `trust/*` only; `device/*` unchanged. Every release since 0.2.0-beta.2
  opens a body with settings.
- Older versions keep `trust/*` as opaque settings and merge them by stamp,
  so they may drop or replace one; new devices restore it from their mirror
  on their next write.
- An older version never anchors or approves. It joins and syncs as today
  and shows as **waiting for approval** on new devices until it is upgraded
  and approved. Its panic signals are not obeyed (it has no standby key
  anyway).
- An older version's factor `vault revoke` and its rotations merge as today;
  trust records survive the re-key because settings are inside the body.
- No server change and no `REVISION` bump.

## 10. Tests

- **Vectors**: root key and `root_fp` from a fixed code; each record kind
  signed deterministically; approval safety code.
- **Parsing**: wrong `vault_id`, wrong signer kind, name not matching hash,
  one signature half bad, `seq` ≥ 2^32, oversize lists, trailing bytes: all
  dropped.
- **Labelling, table-driven**: single approval chain; mutual revoke (both
  UNDEC); three-device cycle; revoke through an approved device (D's fake
  revokes B, B revokes D: disputed); root revoke breaks each; `Leave`;
  `Rekey` after the old key is revoked (OUT); upholds and voids.
- **Convergence (property test)**: random record sets split across 2 to 5
  simulated devices, merged in every order and partition, give identical
  labels; removals and stale stamps from an older-version merge in between
  change nothing after one new-version write.
- **Each attack**: R1 a valid-signed record with maximal numeric fields
  changes no label; R2 a signer with 33 records is OUT on every device,
  honest records kept, 513 settings trimmed deterministically; R3 a
  registry record and an admission for B's id under D-approved key leave
  B's key IN and listed separately; R4 fake ids' revocations change nothing,
  and the e2e revoke deletes their mailbox tokens; R5 a planted root record,
  planted `device/*` records and a forged `trust-state` file never change
  the pin or the labels.
- **Stolen device scenarios** (vaultd e2e, three simulated devices and
  `wrangler dev`): D the only other device counter-revokes, root revoke
  wins; D approves fakes then is revoked, fakes OUT; D revokes everyone
  first, root revoke restores them; D writes empty `trust/*` values with
  maximal stamps; a device that saw the root revoke rejects a copy lacking it.
- **Anchoring**: a device is pinned only after code entry or a confirmed
  code; mismatched safety code leaves it unpinned; untick a planted record.
- **Revoke UI/CLI**: kept password refused without `--keep-password` and a
  terminal confirmation; default path changes it and D's old password no
  longer opens the new file.
- **Older binary** (README B5 job): the previous release opens, edits and
  merges a vault with trust records; the new version then finds every record
  and the same labels.

## 11. Implementation slices

1. **Core** `crates/vault-core/src/trust.rs` (new): records, encoding,
   verification, root derivation, labelling, caps; vectors and property
   tests. No callers.
2. **Merge**: `trust/*` union and valid-beats-removal in the settings merge
   (`vault.rs`), `device/*` preference for approved keys; `vaultd`
   `trust-records` mirror and re-add on write.
3. **Anchor**: `trust-anchor` state file, `vault devices anchor`, GUI and
   mobile banner, pin by code or safety code.
4. **Approve**: requests, `vault devices pending|approve`, approval on the
   new device by code, join-link integration (`vault-cloud` flows, GUI,
   mobile).
5. **Consumers**: registry list shows approver and label; panic and standby
   cache, travel wrapping and activity-log signer display read labels.
6. **Revoke**: rebase the `device-revoke` orchestration (4.2 steps 3 to 11)
   on root records; cascade and upholds screen; password-change default and
   keep confirmation; mailbox pruning by IN claims.
7. **Device-signed revoke, retire, resolve** and the dispute banner.
8. **Docs**: format.md 8.4 and 8, threat-model rows, user guide, device-
   management.md pointers.

Slices 1 to 3 can ship before revoke; until slice 6, nothing acts on labels
except the display.

## 12. Decisions

Decided 2026-12-17: the owner accepted every recommendation below.

1. **Root factors besides the recovery code?** A FIDO2 key's hmac-secret
   could derive a second root. *Recommend:* recovery code only now; a
   security-key root later, as a `RootChange`.
2. **Vaults without a recovery code.** *Recommend:* anchoring makes one;
   revoke device is unavailable until the vault is anchored.
3. **Devices approved only through a revoked device.** Re-approve by a tick
   in the revoke screen, or a fresh handshake? *Recommend:* fresh handshake;
   the names shown are written by the revoked device.
4. **Keep the device-signed revoke at all?** *Recommend:* yes, for
   retiring a device in hand and as a quick cut-off when the code is not at
   hand, clearly labelled "can be contested"; lost devices ask for the code
   by default.
5. **Should waiting (unapproved) devices sync through the server?**
   *Recommend:* cloud joins approve at join time (6.2); folder-sync joins
   stay waiting and lose server access only when a revoke runs.
6. **Server enforcement** (the Worker accepting tokens only for approved
   keys). *Recommend:* not now; it needs a server revision and the root
   public key on the server; revisit after slice 6.
7. **Cap values** (32 records per signer, 16 admissions per approver, 64
   devices, 512 records). *Recommend:* as proposed; honest use is far below.
8. **New emergency sheet and the root set.** *Recommend:* ask for the
   current code to add the new one as a root; otherwise make it an
   unlock-only code and say so.
9. **Split-recovery holders** can rebuild the code and so the root.
   *Recommend:* accept and state it; they can already open the vault.
10. **Keep-password confirmation wording.** *Recommend:* typed phrase in the
    GUI, `--keep-password` plus terminal confirmation in the CLI.
11. **Migration default ticks** (seen in the last 90 days). *Recommend:* as
    proposed, with the server's last seen shown beside each row.
