# Travel mode

Status: **Slice 1 built** (core format: `vault-core::travel`, format.md 8.5); `vaultd`, cloud, apps not yet. Index and shared building blocks: [README.md](README.md).

Before a trip, the person picks collections to take **off** a device. The
device deletes them, their keys and its server access to them. They come
back only when another trusted device puts them back. Someone who makes the
person unlock the device (a border check, a mugging) sees the rest of the
vault but not those collections, and the device cannot be made to fetch
them.

> **Box binding.** Where this document writes a binding as `a || b`, it means
> `Bind { recipient_fp, ids }` of [format.md](../format.md) 8.1: the
> recipient's fingerprint goes in `recipient_fp`, the other values in `ids`
> in the order written, fixed-size numbers as little-endian bytes.

## 1. The constraint that shapes the design

Today a device that can open the person's own vault also holds the person's
**sharing identity** (the seed is in the vault body, sharing.md), and with
it every shared collection the person is in. Anything the device holds, or
can derive from the own vault, an examiner with the unlocked device and the
master password also holds. So:

- Items in the **own vault** cannot be hidden from such an examiner. They
  must be moved into a travel collection first.
- **Family collections** (wrapped to the person's sharing identity) cannot be
  hidden either: the identity is in the own vault. The app does not offer to
  hide them (hiding them in the UI only would be false comfort).
- Hidden data must therefore live in **travel collections**: collection files
  whose key is wrapped to **device keys** (device-management.md 3.1), not to
  the person's identity, plus one offline recovery slot.

## 2. User-visible behaviour

- **Travel collections** (Settings → Travel): the person makes one or more,
  for example "Banking" and "Work admin", and moves items into them (*Move
  to*, as for shared collections). Each is opened by every device of the
  person that is not in travel mode. The first time, the app shows a
  **travel recovery code** (same format as a recovery code) to keep with the
  emergency sheet: it opens travel collections if every device is lost.
- **Turn on travel mode** on device D (on D, or on another device B for D):
  choose collections (default all travel collections). D then:
  1. deletes its copies, keys and server access for them;
  2. replaces its device key (so remnants on its disk are useless,
     section 5.3);
  3. shows a travel badge. Items in those collections disappear from search,
     autofill, the phone's AutoFill and the Secret Service.
- **Turn it off**: only from another trusted device B that is not in travel
  mode: Settings → Devices → D → *Restore travel collections*. B shows D's
  new safety code; the person checks it matches D's screen; B wraps the
  collections to D and sends D a restore message. D downloads and opens
  them. D cannot turn travel mode off by itself, even with the master
  password.
- The app warns when turning on travel mode on the **last** device that is
  not in travel mode ("you would have no way back except the travel recovery
  code") and suggests leaving a device at home.

## 3. Data formats

### 3.1 Travel collection file

An ordinary vault file (format.md 2 to 5) with its own random 256-bit key.
Header slots:

- one `RecipientHybrid` slot per **device** (member = `device_fp`),
  `KEK = HKDF(ss, salt, "vault/kek-recipient/v1" || slot id || device_fp)`
  (unchanged derivation, the member is a device);
- exactly one recovery slot, `RecipientHybrid` to the travel recovery key
  (3.4).

The member list is a new setting `travel-collection`, so no family-sharing
reader can mistake it for a shared collection:

```rust
struct TravelList {
    vault_id: [u8; 16],
    key: [u8; 32],                 // current key fingerprint (format.md 5.1 retired-key hash)
    epoch: u64,                    // +1 on every change
    name: String,                  // <= 64
    owner: [u8; 32],               // the person's sharing identity fingerprint (signer only; no slot)
    devices: Vec<([u8; 32], u64)>, // (device_fp, device_id), the device slots
    slots: Vec<([u8; 16], [u8; 32])>, // (slot id, device_fp), exactly the header's device slots
    recovery_slot: [u8; 16],
}
setting "travel-collection" = postcard({ signed: TravelList, signature })   // context secret-vault/travel-collection/v1
setting "device/<16 hex id>" = postcard(DevicePublic) for each listed device
```

The signer is the person's sharing identity (pinned as owner when the
collection is first opened, like sharing.md check 5). The identity only
proves authorship; it holds no slot, so it cannot open the collection.

### 3.2 Index in the own vault

Setting `travel-collections`:

```rust
struct TravelIndex {
    version: u8,                   // 1
    collections: Vec<TravelRef>,   // <= 16
}
struct TravelRef {
    id: [u8; 16],                  // collection vault_id
    server: String,                // mailbox URL (no token)
    mailbox: String,               // 32 hex
    ca_cert: Option<String>,
}
// TravelIndex also holds recovery_pk: Vec<u8> (1216 bytes, 3.4)
```

No names and no tokens: the names are inside the collection files, and each
device keeps its own mailbox token (3.3).

Three kinds of record decide who may hold travel collection keys. All are
settings in the own vault, signed with device keys (device-management.md
3.1).

**Travel devices.** Setting `travel-approval/<16 hex device_id>`:

```rust
struct TravelApproval {
    version: u8,                   // 1
    device_id: u64,
    device_fp: [u8; 32],           // the device key approved; a new key needs a new approval
    approved_by: u64,              // must differ from device_id, except the first device (4.1)
    at: u64,
    sig: Vec<u8>,                  // approver's device key, context secret-vault/travel-approval/v1
}
```

A device is a **travel device** only with an approval for its current
`device_fp` by another travel device (or the bootstrap of 4.1), written after
a safety-code check between the two (4.6). Registering in the device
registry, or unlocking the vault with the master password, never makes a
device a travel device.

**Hiding.** Setting `travel/<16 hex device_id>`, written by D or by B on D's
behalf:

```rust
struct TravelState {
    version: u8,                   // 1
    device_id: u64,
    epoch: u64,                    // +1 on every change
    hidden: Vec<[u8; 16]>,         // collection ids hidden on this device
    since: u64,
    by: u64,                       // device that turned it on
    device_key_epoch: u64,         // D's key epoch after the rotation
    sig: Vec<u8>,                  // signer's device key, context secret-vault/travel/v1
}
```

**Restoring.** Setting `travel-restore/<16 hex device_id>`:

```rust
struct TravelRestoreRecord {
    version: u8,                   // 1
    device_id: u64,                // D
    clears_epoch: u64,             // the TravelState epoch it ends
    device_fp: [u8; 32],           // D's new key that was checked by safety code
    by: u64,                       // B: must differ from D, be a travel device and not hidden itself
    at: u64,
    sig: Vec<u8>,                  // B's device key, context secret-vault/travel-restore/v1
}
```

**Rule** (every device, deterministic): D is hidden for the ids in its
newest `TravelState` unless a valid `TravelRestoreRecord` with
`clears_epoch >= epoch` exists, signed by a **different** travel device
that is not itself hidden. A `TravelState` that D writes with fewer ids, or
an empty list, **does not** unhide anything: hiding can be added by D, only
cleared by B. So an examiner with D unlocked and the password cannot unhide
D: they would need another travel device's key.

### 3.3 Per-device mailbox access

Each device registers its own access on each travel collection's mailbox
(named `dev-<16 hex device id>`), kept in `vaultd` state file
`travel-access` (mode 0600), not in the synced vault. Hiding deletes D's
access on the server.

### 3.4 Travel recovery secret

`T`, 32 random bytes, shown once as a code in the recovery-code format
(format.md 7) with prefix `T-` on screen and on the emergency sheet. It is
**not** stored anywhere digital (storing it in the own vault would let D
derive it). From it:

```
recovery_kem_seed = HKDF(T, salt = none, info = "vault/travel-recovery/v1/kem")
recovery_pk       = X-Wing public key from recovery_kem_seed          (1216 bytes)
recovery_fp       = SHA-256("vault/travel-recovery-fp/v1" || recovery_pk)
```

Only `recovery_pk` is kept, in `TravelIndex` (3.2). The collection's
recovery slot is a `RecipientHybrid` slot with member `recovery_fp`, so any
member device can add it to a new travel collection, or re-wrap it after a
rotation, **without** knowing `T`. Opening it needs `T` typed in. D holding
`recovery_pk` learns nothing.

`TravelList.recovery_slot` names that slot.

### 3.5 Restore message (signal kind 2, panic-lock.md 3.1)

Body (encrypted, as a README B1 box to D's **new** device X-Wing key):

```rust
struct TravelRestore {
    version: u8,                   // 1
    device_id: u64,                // D
    device_fp: [u8; 32],           // D's new key the box is sealed to
    collections: Vec<([u8; 16], String /* join ticket */)>,
}
box: label "vault/travel-restore/v1", bind = device_fp || u64(device_id), aad = signal header
```

Signed by B's device key inside the signal (`key = 2`). Also offered as a QR
code shown by B and scanned by D, for when the server is not reachable.

## 4. Protocol

### 4.1 Make a travel collection

1. Requires cloud sync (a mailbox per collection on the person's server) and
   device keys on every device that should open it. Devices on older
   versions cannot be members.
2. Make the file with one slot per **travel device** that is not hidden
   (3.2), never for other registered devices, plus one recovery slot to
   `recovery_pk` (made with `T` the first time); sign the list with the
   sharing identity. The very first travel collection bootstraps the set:
   the creating device approves itself (`approved_by = device_id`), and the
   app then asks to approve each other device of the person one by one, each
   with a safety-code check (4.6).
3. Create the mailbox (admin key), register this device's access, add the
   collection to `travel-collections`; the other approved travel devices
   register their own access at their next unlock using a ticket made by a
   member device. Devices that are not approved travel devices get no ticket.

### 4.2 Turn on (hide on D)

Run on D, or on B for D (for example D is already at the airport, or was
taken):

1. Fresh factor proof.
2. **Server access first**: for each chosen collection, the device doing
   this removes D's access on that collection's mailbox **at once**: D
   itself deletes its own; B deletes D's with B's own access to the same
   mailbox (any device access may remove another, docs/cloud-sync.md; the
   admin key works too). From then on D cannot download anything new.
3. For each chosen collection: rotate the key with D's slot removed
   (`epoch + 1`, every item re-encrypted, old key retired), re-sign the list,
   upload. Done by whichever device is doing this.
4. Write `travel/<D>` with the hidden ids and the next `epoch`.
5. If B did steps 1 to 4: **D still holds its local copies, the old key
   and its device seed until it next comes online, unlocks and syncs the own
   vault** (it then runs steps 6 to 8). B's screen says so plainly: "D can no
   longer fetch these collections, but what D already had stays readable on
   D until D comes online. Send a panic lock to D too?" and offers it
   (panic-lock.md).
6. On D: delete the local
   `shared/<id>` folders (files overwritten with zeros before unlinking, best
   effort; see 5.3); zeroize keys in memory.
7. Rotate D's device seed: new `device_seed`, new `device-key` file, the
   **hardware wrap key destroyed** where `hw_kind != 0`; new registry record
   (`key_epoch + 1`).
   D's travel approval is for its old key, so D is no longer a travel device
   until restored.
8. D's sync skips every id in `travel/<D>` (it has no access anyway).

### 4.3 Turn off (restore D, from B)

1. B unlocked, fresh factor proof, B a travel device and not hidden, B ≠ D
   (D's own vaultd refuses to restore itself, and other devices ignore a
   restore record signed by D).
2. B shows D's current safety code (from `device/<D>`); D shows its own; the
   person confirms they match. This stops a key swapped into the registry
   by someone with the vault key.
3. For each hidden collection: B adds a slot for D's current device key
   (wrap the current key; no rotation needed), re-signs the list, uploads.
4. B makes a join ticket per mailbox, builds the restore message, sends it
   as a signal and shows it as a QR code.
5. B writes `travel-restore/<D>` (clearing the current epoch) and a new
   `travel-approval/<D>` for D's new key, both signed by B.
6. D opens the box, registers access with the tickets, downloads, opens,
   and logs "travel mode off".

### 4.4 Device revoked while travelling, or a member device removed

Same as 4.2 step 2 for every travel collection with that device's slot.

### 4.5 Sync behaviour, precisely

- A device opens a travel collection only if its `device_fp` is in the
  list; otherwise it does not download it (no access) and shows nothing, not
  even the name (it cannot read the name).
- When B rotates a collection for any reason, it wraps only to devices that
  are in the current list **and** are approved, unhidden travel devices, so
  a hidden D never gets a slot back by accident.
- D in travel mode still syncs the own vault normally.

### 4.6 New devices and approvals

- A newly enrolled device E (joined with a cloud link or folder sync and
  unlocked with the master password) gets **no** travel slot and no travel
  mailbox access. The Travel page on E says "not a travel device".
- To make E a travel device: on a travel device B that is not hidden,
  *Devices → E → Allow travel collections*. B and E each show a safety code
  (of their device keys); the person checks they match. B then writes
  `travel-approval/<E>`, adds a slot for E's device key to each travel
  collection (wrapping the current key, re-signing the list), and gives E a
  join ticket per mailbox (as in a restore).
- Nothing adds a slot automatically: not enrolment, not a rotation, not a
  new collection (those wrap only to approved, unhidden travel devices).
- So an examiner with an unlocked D and the master password who enrols a
  laptop of their own gets nothing from travel collections; they would need
  a travel device that is not hidden and the person's safety-code check.

## 5. What an examiner with the unlocked D sees

### 5.1 Visible

- Everything in the own vault and in family collections.
- That travel mode is on (`travel/<D>`), since when, and **how many**
  collections are hidden (ids only, from `TravelIndex` and `travel/<D>`).
- D's activity log entries about turning it on.
- The mailbox addresses (not tokens) of travel collections.

- **Items as they were before they were moved into a travel collection**,
  in older copies of the own vault: `vaultd`'s local snapshots
  (`<state>/snapshots`, the newest 20), cloud-folder conflict copies, the sync
  service's version history (OneDrive, Dropbox), backups, and Cloudflare's
  point-in-time recovery of the mailbox. These open with the same master
  password. Mitigations: moving an item into a travel collection makes every
  device delete its own-vault snapshots older than the move (at its next
  unlock), and the guide tells the person to clear the sync service's version
  history; turning travel mode on checks that D holds no snapshot older than
  the newest move and deletes any. What a sync service or backup kept
  cannot be reached by the app: **items that matter should be created in a
  travel collection, or their passwords changed after moving.**

### 5.2 Not visible, not obtainable from D

- Names, items, sizes beyond what the server shows to anyone with no token.
- The collection keys: D's slot was removed and the key rotated after.
- Server access: D's tokens were deleted on the server.
- The travel recovery secret: never stored in the vault.

Travel mode is **not deniable**: it is visible that something is hidden. The
guide says so plainly.

### 5.3 Remnants on D's storage

D's old collection files (encrypted under the old key) and old `device-key`
file (wrapping the old device seed, under the vault key) may survive on
flash storage after deletion. The old device seed opens the old slot in an
old file remnant, which opens the **old** key, which opens the items **as
they were** before the trip. Protection:

- where `hw_kind != 0` (TPM, Secure Enclave, Android Keystore, iOS
  Keychain), the hardware wrap key is destroyed in step 5, so old
  `device-key` remnants are useless;
- where there is no hardware sealing (Linux without a TPM, some VMs), the
  app says before turning travel mode on that a forensic examiner might
  recover the collections as they were, and recommends full-disk encryption
  plus a device with a TPM.

## 6. Compatibility with older versions

- `travel-collections`, `travel/*` are settings; older versions keep them
  and do not show travel collections at all (they do not know them).
- A device on an older version cannot be a travel-collection member and
  cannot be put in travel mode; the travel page lists it as such.
- Travel collection files are new; older versions never open them.

## 7. Threat model

| Actor | Attack | Protection | Residual risk |
| --- | --- | --- | --- |
| Examiner with the unlocked D and the password | Read hidden collections | No key, no access, no derivable secret on D (5.2) | Count of hidden collections; items moved out of travel collections before the trip |
| Same | Read old own-vault copies holding items from before they were moved | Snapshots purged on move and on hide (5.1) | Sync-service history and backups the app cannot reach |
| Same, forensic | Recover deleted files | Hardware wrap key destroyed | Devices without hardware sealing (5.3) |
| Same | Make D restore itself, or write a `travel/<D>` with nothing hidden | Only a restore record signed by a **different** travel device clears hiding; D's own records can only add hiding; D has no collection key or access anyway | The person carries B too, or is made to restore from B remotely; the guide says to leave B at home |
| Same | Enrol a device of their own to get travel slots | Enrolment gives no slot; approval needs an unhidden travel device and a safety-code check (4.6) | A person coerced into approving from B |
| Anyone, while B hides D remotely | Reads D's local copies before D comes online | D's server access is removed at once; B offers a panic lock to D | What D already held stays readable on D until it comes online (stated on B's screen) |
| Same | Swap D's registry key so B restores to the examiner | Safety-code comparison between B and D | Person who skips it |
| A7 server | Sees which device lost access, when | Inherent | Timing metadata |
| A7 server | Withholds a restore signal | QR fallback | — |
| Someone with the vault key (not on D) | Adds a device of their own to travel collections | They need a device that already has a travel collection key to wrap to the new device; the vault key is not enough | None beyond today's |
| Lost all devices | — | Travel recovery code | If that is lost too, travel collections are lost |

## 8. Quantum safety

- Collection keys are wrapped to device keys with X-Wing (ML-KEM-768 +
  X25519); lists and state records are signed with ML-DSA-65 + Ed25519.
- The restore message is an X-Wing box, signed hybrid.
- Recovery slot and collection contents: symmetric, 256-bit.
- Hardware sealing (Secure Enclave ECDH P-256, TPM session salts) is
  classical inside, as in format.md 4.2; its job here is deletion, not
  long-term secrecy against an attacker who has the device.

## 9. Failure and recovery cases

| Case | Behaviour |
| --- | --- |
| B lost while D is travelling | Another non-travelling device can restore; if none, typing the travel recovery code on any trusted device opens the collections and adds that device's slot (D itself is refused: `travel/<D>` is checked, and the person is warned that doing it on D undoes the protection) |
| Restore signal never arrives | QR from B |
| D's key changed again before restore (state wiped) | B uses the key now in `device/<D>`; safety code check catches a mismatch |
| Collection rotated by B while D is hidden | D is not in the list, so nothing changes for D |
| Server unreachable when turning on | Steps 2 to 4 retry; D shows "not hidden yet" in red until done; the local delete and seed rotation happen at once regardless |

## 10. Tests

- File and list: a travel collection with three device slots and one
  recovery slot opens with each device key and the recovery secret; a
  family-collection reader refuses it; a travel reader refuses a family
  collection.
- Hide: after 4.2 the old device seed (from a snapshot) does not open the
  current file; D's token is refused by the server; D's sync skips.
- Restore: wrong safety code aborts; restore box opens only with D's new key;
  a restore record signed by D itself, by a hidden device or by a device that
  is not a travel device is ignored; a `travel/<D>` written by D with an
  empty list leaves D hidden.
- Approvals: a newly enrolled device gets no slot from creation, rotation or
  sync; approval without a matching safety code aborts; an approval for an
  old device key does not cover a new one.
- Remote hide: B removes D's mailbox access before rotating; D's token is
  refused at once; D still opens its local copy until it syncs (expected),
  then deletes it.
- Remnant test (Linux with a software TPM): old `device-key` file copy
  cannot be opened after the hardware key is destroyed.
- Older-version: a vault with `travel-*` settings opens and syncs in the
  current release unchanged.

## 11. Implementation plan

1. **Travel collection format** — `crates/vault-core/src/travel.rs` (new),
   reusing `collection.rs` slot code with device members and a recovery
   slot; vectors. Depends on device-management slice 1.
2. **vaultd** — open travel collections with the device key
   (`crates/vaultd/src/shared.rs`), `TravelCreate/Hide/Restore`, per-device
   access state (`store.rs`).
3. **Cloud** — per-device mailbox access and tickets per collection
   (`crates/vault-cloud/src/share.rs`), signal kind 2 (panic-lock slice 1).
4. **Desktop and CLI** — `vault travel ...` (`crates/vault-cli/src/travel.rs`,
   new), Travel page (`crates/vault-gui/src/app/travel.rs`, new).
5. **Phones** — `crates/vault-mobile`, `mobile/`; the AutoFill extensions
   must also drop hidden items.

## 12. Open questions

- Is a separate **travel recovery code** acceptable, or should travel
  collections be recoverable only from another device?
- Should family collections be hideable with an explicit "not protected"
  label (UI only), or not offered at all (this design)?
- Should hiding also be possible on a **timer** ("restore automatically on
  20 January")? A timer would need the server to hold the keys back, with
  the same trust as emergency access.

Decided (README.md): a separate travel recovery code; family collections not offered.
