# Device management

Status: **Partly built** (device keys, sealed key files, registry records
and list; crash-safe key files: the key file is sealed under a new vault key
and the old file kept as `device-key-prev` until the vault is saved; revoke
device (4.2) in `vaultd` and `vault devices revoke`: password plus a
hardware factor or the recovery code, the contest check and dispute
records, revocation and decision records and the 4.5 state on every device
(reading rules made explicit in format.md 8.4: signer keys pinned per id,
records of a revoked device ignored, epochs bounded, floods never active,
signed settings merged by content), resolving a dispute (`vault devices
resolve`, password plus a second factor), server access (every own-mailbox
access no trusted record claims) and collection access replaced, vault key
rotated, owned collections re-keyed, items marked exposed, a
`revoke-in-progress` record written before the records that resumes, lasts
until the admin key is replaced and can be abandoned; the registry record
now carries `cloud_device`). Not built: the safety-code path of strong
authentication, step 7 (identity succession), steps 5 and 8 (no travel
collections, split recovery or emergency access exist yet), the revocation
notice of step 11, changing the password as part of a revoke of a lost
device (the report says to change it), re-trusting a device whose key
changed (records under a changed key are refused), resume at unlock (a
revoke resumes when run again, because steps 3 and 4 need the client and
the credentials), the standby-keys cache and the signal replay-counter
store. Original status: **Designed**. Index and shared building blocks: [README.md](README.md).

One list of the devices that hold the vault, when each was last seen, and a
**Revoke** that cuts a lost device off and rotates every key it knew. This
design also defines the per-device keys that panic lock, the activity log
and travel mode use (README B3).

## 1. What exists today, and the gap

| Exists | Where | Limits |
| --- | --- | --- |
| Per-device merge ID (random u64) | `vaultd` state file `device` (`Store::device_id`) | Not listed anywhere, no name |
| Cloud devices: id, name, created, last seen (hourly) | Worker `devices` table; `vault cloud devices`, `vault cloud remove ID` | Only cloud-synced devices; removing a token stops downloads but the device still knows the vault key and every secret in it |
| Revoke a factor | `vault revoke` (format.md 6.4): new vault key, items re-keyed, old key retired, slots not re-wrappable removed | Asks which factors to keep; does not know about devices, cloud tokens, collection keys or the sharing identity |
| Paired clients per device | `vaultd` `clients` state, app approvals | Local to each device |
| Remove a family member | `CollectionRemoveMember` rotates the collection key | Per collection, by the owner |

**Gap** (this design): a synced device registry with names and last seen;
per-device signing keys; one **Revoke device** action that removes server
access, rotates the vault key, the keys of every collection the device could
open, the sharing identity it knew, the cloud admin key, split-recovery and
emergency secrets, and lists what cannot be rotated automatically (the
passwords themselves).

## 2. User-visible behaviour

- Settings → **Devices** (and `vault devices`): one row per device: name,
  platform, enrolled date, **last seen** (the newer of the device's own
  signed note and the server's `lastSeen`), which unlock methods were enrolled
  on it (TPM, Windows Hello, Secure Enclave), whether it is in travel mode,
  and "this device".
- **Rename** (any device, synced).
- **Revoke** (`vault devices revoke ID`): needs the **master password plus
  a second factor** on the device doing it (a FIDO2 key, a TPM slot with its
  PIN, Windows Hello or Touch ID backed by a hardware slot, or the recovery
  code), or, on a vault with no second factor, the master password plus a
  **safety-code comparison** with a third device (neither the revoker nor the
  target). Shows what will happen:
  1. the device loses server access now (own mailbox and every collection
     mailbox);
  2. the vault key is rotated, every item re-keyed, slots enrolled on that
     device removed;
  3. every shared collection the person owns or is in, and every travel
     collection, gets a new key (owned) or a new access (member);
  4. the person's **sharing identity** is replaced; owners of collections
     the person is a member of are asked to re-add them (a voice check
     again);
  5. split recovery shares are re-made (holders get new shares) and
     emergency packages are rebuilt with a new copy key;
  6. the cloud admin key is replaced if the Cloudflare API token is kept,
     else the user is told how;
  7. a **checklist** of what cannot be rotated by the app: every password,
     TOTP seed, passkey, SSH and OpenPGP key that was in the vault. The health
     page (vault-health.md) shows "exposed to a revoked device" on each item
     until it is changed or dismissed.
- A revoked device that comes back online: its sync is refused (retired
  key), the server rejects its tokens, and its app shows "This device was
  revoked on … by …". Its panic locks are ignored only once the revocation
  is **settled** (4.5); a lock is harmless, so until then they are obeyed.
- **Disputes**: if two devices revoke each other (or form a cycle), nothing
  is applied automatically. Every device shows a red banner "Revocations
  conflict: B and D revoked each other" and the person resolves it (4.5).

## 3. Data formats

### 3.1 Device keys (README B3)

Each installation of `vaultd` (and each phone app) has two 32-byte seeds,
made on first unlock after upgrade:

| Seed | Derives | Stored | Available |
| --- | --- | --- | --- |
| `device_seed` | X-Wing key (travel collections), ML-DSA-65 + Ed25519 signing key (registry, activity log, travel and restore messages) | `vaultd` state file `device-key`, sealed (3.2) | Only while the vault is unlocked |
| `standby_seed` | ML-DSA-65 + Ed25519 signing key only (panic signals, locked-time log notes; never revocation notices) | `vaultd` state file `standby-key`, sealed under the platform keystore where there is one (3.2), else mode 0600 to `vaultd`'s user | Also while locked |

Derivation reuses `Identity` (identity.rs) with a different prefix, so no
new primitives:

```
part(seed, prefix, name) = HKDF(seed, salt = none, info = prefix || name)
device:  prefix "vault/device/v1/"  names "kem", "mldsa", "ed25519"
standby: prefix "vault/standby/v1/" names "mldsa", "ed25519"
device_fp  = SHA-256("vault/device-fp/v1"  || postcard(DevicePublic))
standby_fp = SHA-256("vault/standby-fp/v1" || postcard(StandbyPublic))
```

`DevicePublic` has the same shape as `PublicIdentity` (kem 1216, mldsa 1952,
ed25519 32). `StandbyPublic` is `{ mldsa: 1952, ed25519: 32 }`. Different
prefixes mean a device key can never equal a sharing identity key, and the
fingerprint labels differ so one cannot stand in for the other.

### 3.2 Sealed seed files

```
device-key  = "VDKEY\0\0\x01" || vault_id[16] || device_id u64 || hw_kind u8 ||
              hw_blob_len u16 || hw_blob || nonce[24] || commit[32] || ciphertext[32+16]
wrap_key    = HKDF(ikm  = vault_key || hw_secret,          (hw_secret = 32 zero bytes when hw_kind = 0)
                   salt = vault_id,
                   info = "vault/device-seed-wrap/v1" || u64(device_id))
aad         = every byte of the file before nonce
standby-key = "VSKEY\0\0\x01" || device_id u64 || hw_kind u8 || hw_blob_len u16 || hw_blob ||
              nonce[24] || commit[32] || ciphertext[32+16]
standby wrap_key = HKDF(ikm = hw_secret or 32 zero bytes, salt = u64(device_id), info = "vault/standby-seal/v1")
aad              = every byte of the file before nonce
(with hw_kind = 0 the wrap only binds the file to its device id; protection is
the file mode and vaultd's own user, as for cloud/device.conf)
```

`hw_kind`: 0 = none, 1 = TPM sealed object (Linux/Windows, as `PasswordTpm`
without PIN or PCR), 2 = Secure Enclave (`VMSEP1` style), 3 = Android
Keystore, 4 = iOS Keychain (this-device-only). `hw_secret` is 32 bytes
unsealed by that hardware. The hardware part makes deleting the seed
effective on flash storage: destroying the hardware key is enough
(travel-mode.md relies on this). After a vault key rotation, `vaultd`
re-wraps `device-key` under the new key (it holds both at that moment).

### 3.3 Registry entries (synced settings)

Setting `device/<16 hex device_id>`, written only by that device:

```rust
struct DeviceRecord {
    version: u8,                  // 1
    device_id: u64,
    name: String,                 // <= 64
    platform: u8,                 // 1 Linux, 2 Windows, 3 macOS, 4 iOS, 5 Android
    created: u64,
    device_pub: Vec<u8>,          // postcard(DevicePublic), 3200 bytes
    standby_pub: Vec<u8>,         // postcard(StandbyPublic), 1984 bytes
    key_epoch: u64,               // +1 when this device rotates its seeds (travel mode)
    cloud_device: Option<String>, // 16 hex, the server's id for this device on the own mailbox
    local_slots: Vec<[u8; 16]>,   // slots only this device can use (TPM, Hello, SE)
    last_seen: u64,               // day resolution (rounded down to 00:00 UTC)
    sig: Vec<u8>,                 // device key signature, context secret-vault/device/v1
}
```

About 8.8 KB. `last_seen` is updated at most once a day, on unlock, so
syncing does not churn.

Revocations are **requests** that a later confirmed decision can
supersede. Two kinds of record, each under its own setting name so no
settings merge (format.md 5.2) can silently drop one:

Setting `device-revoked/<16 hex target>/<16 hex revoker>`, one per
(target, revoker), rewritten only by that revoker:

```rust
struct DeviceRevocation {
    version: u8,                  // 1
    target: u64,
    target_fp: [u8; 32],          // the revoked keys
    target_standby_fp: [u8; 32],
    revoker: u64,
    epoch: u64,                   // max epoch of every revocation and decision record + 1
    at: u64,
    reason: u8,                   // 1 lost or stolen, 2 retired, 3 other, 4 dispute (see 4.5)
    auth: u8,                     // 1 password + hardware factor, 2 password + recovery code,
                                  // 3 password + safety code with a third device
    sig: Vec<u8>,                 // revoker's device signature, context secret-vault/device-revoke/v1
}
```

Setting `device-decision/<16 hex target>/<16 hex decider>`:

```rust
struct DeviceDecision {
    version: u8,                  // 1
    target: u64,
    state: u8,                    // 1 keep, 2 revoke
    epoch: u64,                   // higher than every record it settles
    settles: Vec<(u64, u64)>,     // (revoker, epoch) of the revocation records it answers
    decider: u64,
    at: u64,
    auth: u8,                     // as above; 1, 2 or 3 required
    sig: Vec<u8>,                 // decider's device signature, context secret-vault/device-decision/v1
}
```

Records are never deleted by the app (a pruning rule keeps only the newest
4 per target). `auth` is enforced by the writing device's `vaultd` and
recorded for display; other devices cannot check a password proof, so it is
a policy on honest devices, not a proof (section 6 says what follows). How
records combine into a device's state is in 4.5.

**Known gap (trust on first use).** A record carries no vault id and no
link to the one before it, and a reader checks only the self-signature. So
someone who holds the vault key can file an old record again, or a new one
under a fresh id. Readers (built) keep the highest `key_epoch` seen per
device id with its key fingerprint, and warn about an older record or another
key at the same epoch; `key_epoch` above 2^32-1 (the signal frame's `u32`) is
refused; and revoke (4.2 steps 3 and 4) deletes only the `local_slots` and
`cloud_device` that no other record also lists. A real fix needs the vault id
and a hash of the previous record inside the signed record: a format
decision, not taken here.

### 3.4 Identity succession (sharing identity rotation)

```rust
struct Succession {
    version: u8,                  // 1
    old_fp: [u8; 32],
    new: Vec<u8>,                 // new encoded PublicIdentity
    at: u64,
    sig_old: Vec<u8>,             // old identity, context secret-vault/identity-succession/v1
    sig_new: Vec<u8>,             // new identity, same context
}
```

Stored in each affected collection as setting `succession/<hex old fp[0..16]>`
(written by the collection owner) and sent to owners of other collections by
the person (by any channel, as a card).

## 4. Protocol

### 4.1 Enrol (every device, once, on the first unlock after upgrade)

1. Make `device_seed` and `standby_seed`; seal and store (3.2).
2. Write `device/<id>`; sync.
3. Cache every non-revoked device's `standby_pub` in state file
   `standby-keys` (for checking panic commands while locked; panic-lock.md).

### 4.2 Revoke device D (on device B)

Order matters: access first, then keys, so nothing new reaches D.

1. Strong authentication on B (section 2: password plus a second factor,
   or password plus a safety-code check with a third device).
2. **Contest check**: if any unsuperseded revocation record names **B** as
   its target, or D has revoked B, B does not revoke: it writes a
   `DeviceRevocation` with `reason = 4` (dispute) and stops; nothing is
   rotated and the dispute flow (4.5) takes over. Otherwise write
   `device-revoked/<D>/<B>` **and** `device-decision/<D>/<B>` (revoke) with
   the same new epoch: an uncontested revoke made with strong authentication
   is settled at once.
3. Cloud: `DELETE /v1/m/<own>/devices/<D's cloud id>`; for each collection
   mailbox the person has access to (shared access, one per person, see
   sharing.md), register a fresh access for the person, store it in
   `shared-collections`, delete the old access. For each travel collection
   (per-device access), delete D's access.
4. Rotate the vault key (format.md 6.4) with `keep` = every slot B can
   re-wrap: password, recovery codes typed now, B's own device slots, but **never** the split-recovery
   and emergency secrets: the revoked device had the body, so they count as
   exposed and are re-made in step 8. Slots in D's
   `local_slots` are removed.
5. Travel collections: remove D's slot, rotate key (travel-mode.md 4.4).
6. Owned family collections: rotate the collection key (as removing a member,
   but no member is removed) and re-sign the member list.
7. Sharing identity (always, decision 1 in README.md): make a new identity, write it to `sharing-identity`,
   and a `Succession` signed by both. For owned collections: re-sign the
   member list under the new identity and store the succession. For
   collections where the person is a member: produce a new sharing card and
   a message to each owner ("re-add me"); their apps show the succession
   but **require a voice check** before replacing the member, because D also
   holds the old identity and could sign a competing succession (4.4).
8. Split recovery: re-make (recovery-split.md 4.5), holders get new shares.
   Emergency access: rebuild each package with a new copy key
   (emergency-access.md 5.6); pending requests keep their deadline.
9. Cloud admin key: if `api_token` is kept, deploy with a new admin key
   (`vault cloud update`) and store it; else show the steps.
10. Mark items "exposed to a revoked device" (a hidden custom field
    `Vault exposed <device id>` with the revocation time, read by the health
    page; old versions show it as a hidden field).
11. Write, sync, and send a revocation notice (panic-lock.md, kind 3). It
    only asks other devices to sync; locked devices change nothing because
    of it.

### 4.3 Last seen

- Device side: on unlock, if `last_seen` is older than today, update and
  re-sign the record.
- Server side: `GET /v1/m/<id>/devices` already returns `lastSeen` (hourly).
- Display: the newer of the two, labelled with its source; the server's
  value is untrusted (a hostile server can make a device look active).

### 4.4 Identity succession checks (other people's apps)

A member's or owner's app that sees a succession for a pinned fingerprint:

1. Verify both signatures.
2. If two different successions for the same old fingerprint exist, refuse
   both and show "conflicting key change for Asha; check with Asha by voice".
3. Otherwise show "Asha's key changed; read the new safety code with Asha"
   and only replace the pinned fingerprint after the user confirms the voice
   check. Until then the old identity stays pinned and the collection keeps
   working.

### 4.5 Revocation state and disputes

Every device computes each device T's state from the synced records, the
same way on every device (deterministic):

1. **Decided**: take the `DeviceDecision`s for T with the highest epoch.
   If they all say the same and no revocation record for T, or by T, has a
   higher epoch, T's state is that decision: **settled revoked** or **kept**.
   If they disagree, T is **disputed**.
2. Otherwise, if there is a revocation record for T: it is **contested**
   when its revoker is itself the target of a revocation record or a revoke
   decision that is not superseded (mutual or cyclic revocation), or when
   it is a dispute record (`reason = 4`). Contested → T and the revoker are
   both **disputed**. Uncontested → T is **revoked, unsettled** (this only
   happens when a decision has not synced yet).
3. Otherwise T is **active**.

What each state does:

| State | Sync and keys | Panic locks from T (panic-lock.md 5.2) |
| --- | --- | --- |
| Active, kept | Normal | Obeyed |
| Revoked, unsettled | Treated as revoked for keys (no new slots, no wrapping to T) | Obeyed |
| Settled revoked | Revoked | Ignored, once this device has synced the decision while unlocked |
| Disputed | **Nothing automatic**: no rotation, no slot removal, no server-access change is triggered by the dispute; both devices keep what they have; every device shows the banner | Obeyed |

**Resolving** (any device, including one in the dispute): master password
plus a second factor, or master password plus a safety-code comparison
between the resolving device and a device that is not in the dispute. The
person picks, for each disputed device, *keep* or *revoke*; the app writes
one `DeviceDecision` per device with epoch = highest existing + 1 and
`settles` listing the records it answers, then runs the revoke flow (4.2,
from step 3) for each device decided *revoke*. A later revocation with a
higher epoch can again supersede a decision; a decision is never final.

Concurrent revokes (B and D each revoke the other before seeing the other's
record): both rotate the vault key; the usual merge picks one key
(format.md 5.1); both records exist, so both are disputed; slots that the
losing rotation removed are listed for re-enrolment once the person
resolves.

## 5. Compatibility with older versions

- `device/*`, `device-revoked/*`, `device-decision/*` and `succession/*`
  are settings; older
  versions keep them without reading. A device still on an older version
  has no registry entry; the list shows it from the server's device table as
  "older version, no device key".
- Revoke uses the existing format.md 6.4 rotation and the existing
  `retired_keys`, so an older version on another device behaves exactly as
  after today's `vault revoke`.
- A collection with a succession setting opens on older versions (settings
  are ignored); the signed member list's owner is still pinned by
  fingerprint, so an older member's app refuses a list signed by the new
  owner identity until that member upgrades. The owner is told which members
  are on older versions (from their last activity, if known) before rotating.

## 6. Threat model

| Actor | Attack | Protection | Residual risk |
| --- | --- | --- | --- |
| Thief of a device (A1) who also gets the password | Keeps reading new data | Revoke: server access gone, vault and collection keys rotated, retired keys refuse its copies | Everything it already had; the checklist tells the user what to change |
| Revoked device | Writes an "un-revoke" record | Needs the new vault key; records are never removed, only superseded by a higher-epoch decision, which needs strong authentication | Someone who also has the password and a second factor (below) |
| Thief with an unlocked device D **and the master password** | Revokes every other device so that their later panics are ignored and they lose their keys | Revoke needs a second factor or a safety-code check with a third device, which the thief lacks; even with it, devices that answer by revoking D create a **dispute**, which applies nothing automatically; panics are obeyed from every device that is not settled-revoked, and no signal changes that while locked | A thief with the password **and** a second factor is indistinguishable from the owner; the owner's way out is to change the password and revoke factors from a device they hold (shown in the dispute banner) |
| Same thief | Answers the owner's revoke of D with a counter-revoke | D sees B's record against it, so its revoke becomes a dispute record (4.2 step 2); B's settled decision stands until the person resolves | The dispute banner on every device until resolved |
| Revoked device | Signs a competing identity succession | Two successions → refused; voice check required to accept even one | Users who skip the voice check |
| Revoked device | Issues panic commands | Ignored once the revocation is settled and synced; obeyed before that (a lock is safe) | Nuisance locks, rate-limited (panic-lock.md 5.3) |
| Hostile server (A7) | Lies about last seen, keeps a revoked token working | Last seen labelled by source; a token only ever gives ciphertext; keys are rotated regardless | Revoked device may keep downloading new ciphertext it cannot open |
| Someone with the vault key (A3/A4 on any device) | Adds a fake device record | They already have everything; records carry device signatures, so they cannot forge another device's | As today |
| Attacker forging "exposed" marks | Nuisance | Only key holders can write | Accepted |

## 7. Quantum safety

- Registry and revocation signatures: ML-DSA-65 + Ed25519, both required.
- Device X-Wing key (ML-KEM-768 + X25519) for travel collections.
- Sealed seed files: symmetric (HKDF, XChaCha20-Poly1305). The hardware
  part may use classical ECC inside (Secure Enclave P-256, TPM session salt),
  which only matters for an attacker who also has the vault key (it is mixed
  in) or the device itself; same as format.md 4.2.
- Server tokens: random 256-bit, TLS possibly classical (A6 cloud row).

## 8. Failure and recovery cases

| Case | Behaviour |
| --- | --- |
| Revoke interrupted after step 2 | Steps are idempotent; the next unlock on B resumes from a `revoke-in-progress` state record in B's state directory |
| Server unreachable during revoke | Key rotations still happen locally and sync later; the device list shows "server access not yet removed" until it is |
| Dispute never resolved | Banner stays on every device; both devices keep working; panics from both obeyed |
| Revoking the device you are on | Refused; use another device, or "Forget this device" (deletes local state and its own server token) |
| Last remaining device | Revoking others is fine; revoking all is refused |
| Seed file lost (state directory wiped) | New seeds, new record with `key_epoch + 1`; the old record's keys are replaced |
| Collection owner on an older version | Member identity succession waits until the owner upgrades; the member stays in with the old identity, still known to D (warned) |

## 9. Tests

- Vectors: device and standby keys from a fixed seed; fingerprints; a
  signed record; a signed revocation (deterministic ML-DSA).
- Merge: concurrent `last_seen` update and revocation in any order → revoked.
- State computation (4.5), table-driven: single uncontested revoke
  (settled), mutual revoke (both disputed, nothing rotated), three-device
  cycle, concurrent revokes before sync, decision superseded by a newer
  revocation, disagreeing decisions at the same epoch (disputed), dispute
  record, pruning keeps the deciding records.
- Strong authentication: revoke and resolve refused with the password
  alone; accepted with each second-factor kind and with the safety-code
  path; the safety-code path refuses a third device that is itself in the
  dispute.
- Thief scenario: D (unlocked, password known, no second factor) cannot
  revoke; with a second factor, its revocations of A and B are answered by
  A and B, and locked device C still obeys A's and B's panics throughout.
- Revoke end-to-end in `vaultd` tests with three simulated devices and a
  `wrangler dev` server: D's token rejected, D's copy refused (retired
  key), collections re-keyed, identity succession present, exposed marks set.
- Succession: valid, one signature bad, two conflicting, voice-check gate.
- Older-version compatibility: golden file from the current release opens
  after a revoke made by the new code, and vice versa.

## 10. Implementation plan

1. **Device keys** — `crates/vault-core/src/device.rs` (new; `Identity`
   generalized with a prefix in `identity.rs`), sealed seed format; vectors.
2. **Hardware sealing** — `crates/vault-hw/src/{tpm2.rs,wintpm.rs,enclave.rs}`
   reuse; `crates/vaultd/src/store.rs` state files.
3. **Registry** — `vaultd` writes and reads `device/*`, `device-revoked/*`;
   `vault devices` list and rename (`crates/vault-cli/src/devices.rs`, new);
   IPC `Devices`, `DeviceRename`.
4. **Revoke device** — `vaultd` orchestration (`DeviceRevoke`), reusing
   `Vault::revoke`, `vault-cloud` token calls, collection rotation in
   `crates/vault-core/src/collection.rs`.
5. **Identity succession** — `collection.rs` and `crates/vaultd/src/shared.rs`
   accept-with-voice-check; GUI prompts in `crates/vault-gui/src/app/sharing.rs`.
6. **Desktop and phones** — `crates/vault-gui/src/app/devices.rs` (new),
   `crates/vault-mobile/src/manage.rs`.

## 11. Open questions

- Is a day the right resolution for last seen (privacy versus usefulness)?
- Should a device that has not been seen for, say, 180 days be suggested for
  revocation?
