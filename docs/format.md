# Vault file format, version 1

Version: draft 1 (2026-10-17). Status: proposed; frozen when `vault-core` passes its test vectors.
Source of truth for `vault-core`. Implements the Vault Project Brief, Revision 2, sections 5 and 6.

## 1. Conventions

- Integers are little-endian unless stated otherwise.
- `||` is byte concatenation. String literals are ASCII with no terminator.
- Structured fields are encoded with `postcard` (serde, version 1.x). Postcard is deterministic for a given struct and has no maps. Readers decode each encoded structure and reject it unless re-encoding reproduces the stored bytes exactly (no trailing bytes, no non-minimal varints). So the stored bytes and the re-encoded structure always agree, and MACs and AAD can be computed over either.
- `HKDF(ikm, salt, info)` is HKDF-SHA256 with a 32-byte output unless stated otherwise.
- `AEAD` is XChaCha20-Poly1305 (`chacha20poly1305` crate). Nonces are 24 random bytes from `getrandom`, fresh for every encryption.
- All random values come from `getrandom`.

## 2. File layout

A vault is one file, replaced atomically on every write.

```
offset  size        field
0       8           magic = "SVAULT\x00\x01"
8       2           format_version = 1 (u16)
10      4           header_len (u32)
14      header_len  header_bytes   (postcard: Header)
..      32          header_mac
..      8           body_len (u64)
..      body_len    body_bytes     (postcard: SealedBody)
```

Readers reject: a wrong magic, `format_version` other than 1, `header_len` above 1 MiB, `body_len` that does not match the remaining file length, and any trailing bytes.

## 3. Header

```rust
struct Header {
    vault_id: [u8; 16],          // random, fixed for the vault's life
    aead: AeadId,                // 1 = XChaCha20-Poly1305; anything else rejected in v1
    slots: Vec<Keyslot>,         // 1..=32 slots
}

struct Keyslot {
    meta: KeyslotMeta,
    nonce: [u8; 24],
    commit: [u8; 32],
    wrapped_vault_key: [u8; 48], // 32-byte key + 16-byte tag
}

struct KeyslotMeta {
    id: [u8; 16],                // random
    kdf: Option<Argon2Params>,   // None only for Recovery and RecipientHybrid
    salt: [u8; 32],              // HKDF salt for the KEK, random per slot
    factor: Factor,
}

struct Argon2Params {
    m_kib: u32,                  // memory in KiB
    t: u32,                      // iterations
    p: u32,                      // lanes
    salt: [u8; 32],              // Argon2 salt, random per slot
}                                // Argon2 version is always 0x13

enum Factor {
    PasswordOnly,
    PasswordFido2 {
        credential_id: Vec<u8>,  // max 1023 bytes
        rp_id: String,           // max 253 bytes
        prf_input: [u8; 32],     // random
        require_uv: bool,
    },
    PasswordTpm {
        blob: Vec<u8>,           // max 4 KiB: marshalled TPM2B_PUBLIC || TPM2B_PRIVATE
        pcr_policy: Option<PcrPolicy>,
        has_pin: bool,
    },
    Recovery,
    // Reserved for later versions; v1 readers reject a slot of these kinds
    // but still parse the file and may unlock with another slot.
    PasswordPasskeyPrf,          // variant index reserved
    PasswordDevice,              // variant index reserved
    PasswordPhone,               // variant index reserved
    RecipientHybrid {            // a member of a shared collection (3.2)
        member: [u8; 32],        // fingerprint of the member's sharing identity
        encapsulated: Vec<u8>,   // X-Wing ciphertext, exactly 1120 bytes
    },
}

struct PcrPolicy { bank: u8 /* 1 = SHA-256 */, pcrs: Vec<u8> /* e.g. [7] */ }
```

Reserved variants carry no data in v1. A later format version gives them fields and bumps `format_version`.

`RecipientHybrid` was reserved the same way until family sharing gave it its
fields. It appears only in shared-collection files (section 3.2), never in a
person's own vault, so `format_version` stays 1: a program from before family
sharing cannot parse a collection file, and never needs to.

No human-readable labels live in the header. Slot labels ("work laptop", "blue YubiKey") are stored encrypted in the body (section 6).

### 3.1 Parse-time bounds

Checked before any KDF runs. Violations are a hard error for that slot.

| Field | Min | Max |
| --- | --- | --- |
| `m_kib` | 65 536 (64 MiB) | 1 048 576 (1 GiB) |
| `t` | 1 | 10 |
| `p` | 1 | 8 |
| `m_kib × t` | | 2 097 152 (2 GiB of memory passes) |
| slots | 1 | 32 |

The header MAC can only be checked after a slot's KDF has run, so these caps
are what stops a tampered file from asking for minutes of work or more memory
than a phone has before it is found out. They allow just under three times the
writer default. In 0.2.0-beta.1 and earlier the maxima were 4 GiB, `t = 20` and
`p = 16`; no writer ever used more than the default, so no vault made by
Secret Vault is affected.

Writers default to `m_kib = 262 144`, `t = 3`, `p = 4`, then calibrate upward to about 0.5 to 1 s on the enrolling machine.

### 3.2 Shared collections

A shared collection (docs/sharing.md) is a vault file of this same format
with its own vault key, kept apart from each member's own vault. Its header
has one `RecipientHybrid` slot per member and no other kind of slot (adding a
password or device slot is refused). Each slot's `kdf` is `None`. Who the
members are, and that the owner chose them, is in the signed member list
(section 5.3), which every reader checks against the header before trusting
the file.

The X-Wing KEM is draft-connolly-cfrg-xwing-kem (ML-KEM-768 + X25519): public
key `pk_M (1184) || pk_X (32)`, ciphertext `ct_M (1088) || ct_X (32)`, shared
secret `SHA3-256(ss_M || ss_X || ct_X || pk_X || "\.//^\")`. `vault-core`
checks it against the draft's first test vector.

## 4. Unlocking a keyslot

### 4.1 Password input

The password is normalized to Unicode NFC and encoded as UTF-8. No trimming, no case folding.

### 4.2 Hardware secret per factor

| Factor | `hw_key` (32 bytes) |
| --- | --- |
| `PasswordOnly` | 32 zero bytes |
| `PasswordFido2` | hmac-secret output for `salt1 = SHA-256("WebAuthn PRF" || 0x00 || prf_input)`, with UV performed if and only if `require_uv` |
| `PasswordTpm` | Random secret sealed in `blob`, unsealed with the PIN (if `has_pin`) and PCR policy (if set), over a salted, encrypted session (Linux). A blob starting with `VWTPM2` was made on Windows: `VWTPM2 \|\| u16 LE public_len \|\| TPMT_PUBLIC \|\| TPM2B_PRIVATE contents`, the same kind of sealed object, under Windows' storage key at `0x81000001`. A blob starting with `VWTPM1` was made on Windows by earlier versions; it is kept and parsed (so sync preserves it) but no longer unlocks: `VWTPM1 \|\| u8 oaep_hash (1 = SHA-256) \|\| u16 LE key_len \|\| opaque Platform Crypto Provider key blob \|\| RSA-OAEP ciphertext of the secret`, decrypted by that TPM-bound RSA-2048 key with the PIN as its usage auth. It is not post-quantum (see docs/windows.md). A blob starting with `VMSEP1` was made by a Mac's Secure Enclave (`vault-se`, contrib/macos/secure-enclave): `VMSEP1 \|\| u16 BE key_len \|\| enclave key data (CryptoKit `dataRepresentation`, usable only by that Mac's enclave) \|\| one-time P-256 public key (65 bytes, X9.63) \|\| salt (32) \|\| AES-256-GCM nonce \|\| ciphertext \|\| tag (12 + 32 + 16)`. The AES key is HKDF-SHA256(ECDH(enclave key, one-time key), salt, info = `secret-vault/secure-enclave/v1` \|\| one-time public key); everything before the AES-GCM part is its associated data. No PIN and no PCR policy. ECDH is classical, but the enclave key's public half is stored nowhere, so the file alone does not give a quantum attacker both public keys it would need |
| `Recovery` | Not used, see 4.3 |

The FIDO2 salt construction matches the WebAuthn PRF extension, so a PRF passkey yields the same secret for the same credential. A phone passkey slot is therefore a `PasswordFido2` slot with `require_uv = true` (phones always verify the user): `hw_key` is the passkey's PRF output for `prf_input`. The reserved `PasswordPasskeyPrf` variant stays unused in format version 1. The client, not `vaultd`, runs the passkey and passes the output to `vaultd` (see docs/threat-model.md, A3).

### 4.3 KEK

```
slot_aad = "vault/slot-aad/v1" || vault_id || u16(format_version) || postcard(meta)

daily-use slots:
  pw_key = Argon2id(password, meta.kdf.salt, meta.kdf.{m_kib,t,p}, out = 32)
  KEK    = HKDF(ikm  = pw_key || hw_key,
                salt = meta.salt,
                info = "vault/kek/v1" || meta.id)

Recovery:
  KEK    = HKDF(ikm  = recovery_secret,
                salt = meta.salt,
                info = "vault/kek-recovery/v1" || meta.id)

RecipientHybrid (3.2):
  ss     = X-Wing.Decapsulate(member's X-Wing secret key, meta.factor.encapsulated)
  KEK    = HKDF(ikm  = ss,
                salt = meta.salt,
                info = "vault/kek-recipient/v1" || meta.id || meta.factor.member)
```

`postcard(meta)` is taken from the stored header bytes, so it covers the factor type, KDF parameters, `require_uv`, `rp_id`, the PCR policy and every other field that decides how the KEK is derived.

### 4.4 Key commitment and unwrap

For any key `K` used with the AEAD in this format:

```
K_enc    = HKDF(K, salt = none, info = "vault/enc/v1")
K_commit = HKDF(K, salt = none, info = "vault/commit/v1")
commit   = HMAC-SHA256(K_commit, nonce)
```

The AEAD always runs under `K_enc`, never under `K` directly. Decryption first recomputes `commit` and compares it in constant time; a mismatch means "wrong key for this record" and the AEAD is not run.

Unwrapping a slot:

```
check commit(KEK, slot.nonce) == slot.commit           else: wrong factor
vault_key = AEAD_open(K_enc(KEK), slot.nonce, slot.wrapped_vault_key, aad = slot_aad)
                                                        else: corrupt slot
```

### 4.5 Header MAC

```
K_header   = HKDF(vault_key, salt = vault_id, info = "vault/header-mac/v1")
header_mac = HMAC-SHA256(K_header, bytes[0 .. 14 + header_len])
```

The MAC covers the magic, version, length and the full header bytes. It is verified immediately after a slot unwraps. A mismatch is a hard error and the vault key is zeroized: someone with write access to the file has edited the slot list.

### 4.6 Parked key (quick unlock)

Not part of the file. With quick unlock on, `vaultd` keeps a locked vault's key in memory as

```
wrap_key = 32 random bytes, new on every lock, held only in memory
parked   = seal(wrap_key, aad = "vault/parked-key/v1" || vault_id, vault_key)
```

using the same commitment AEAD as everywhere else (section 4.4). Re-opening unseals `vault_key` and then verifies the current file's header MAC and body as in 4.5 and 5, so a file whose key was rotated (a revoke, possibly synced from another device) or that was replaced refuses the parked key. It never adds a keyslot and never satisfies a request that proves a factor (pairing, revoking, key export).

`vaultd` never writes the parked key anywhere. The phone apps ([`mobile.md`](mobile.md)) do: they store it in the app's private storage and keep `wrap_key` in the platform keystore behind biometrics (Android Keystore, iOS Keychain), so the vault can be re-opened with a face or fingerprint after the app was closed. The stored encoding is

```
parked_bytes = "VPARK\0\0\x01" || vault_id[16] || nonce[24] || commit[32] || ciphertext[32] || tag[16]   // 128 bytes
```

It is still not part of the vault file, is never synced, and the same rules apply: it opens only the file it was made from, until that file's key is rotated.

## 5. Body

```rust
struct SealedBody {
    nonce: [u8; 24],
    commit: [u8; 32],
    ciphertext: Vec<u8>,          // AEAD output of padded postcard(Body)
}

body_key = HKDF(vault_key, salt = vault_id, info = "vault/body/v1")
body_aad = "vault/body-aad/v1" || vault_id || u16(format_version) || header_mac
```

Binding `header_mac` into the body AAD ties the body to exactly this header, so a body cannot be moved onto a different header of the same vault.

The plaintext is `u64(len) || postcard(Body) || zero padding`, where `len` is the length of `postcard(Body)`. The total is padded to the next size bucket: the next multiple of 4 KiB up to 64 KiB, then the next multiple of 64 KiB. Readers reject non-zero padding and a plaintext whose length is not exactly the bucket size.

```rust
struct Body {
    generation: u64,              // +1 on every write; rollback detection (threat model A5)
    slot_labels: Vec<([u8; 16], String)>, // slot id -> label
    items: Vec<ItemRecord>,
    clocks: Vec<([u8; 16], Clock)>,       // item id -> version vector (5.1)
    tombstones: Vec<([u8; 16], Clock)>,   // deleted item id -> vector at deletion
    removed_slots: Vec<[u8; 16]>,         // every slot ever removed, sorted
    key_epoch: u64,               // +1 on every revoke (6.4)
    retired_keys: Vec<[u8; 32]>,  // fingerprints of vault keys moved on from (5.1), sorted
    settings: Vec<Setting>,       // vault-wide settings (5.2), by name
}

struct Setting {
    name: String,                 // 1 to 64 bytes, such as "cloud-sync"
    stamp: u64,                   // +1 on every change of this setting
    device: u64,                  // device ID of the writer (5.1)
    value: Vec<u8>,               // at most 16 KiB; empty = removed
}

struct Clock(Vec<(u64, u64)>);    // (device id, edit count), sorted by device, no zero counts

struct ItemRecord {
    item_id: [u8; 16],
    version: u64,                 // +1 on every edit of this item
    key_nonce: [u8; 24],
    key_commit: [u8; 32],
    wrapped_item_key: [u8; 48],
    data_nonce: [u8; 24],
    data_commit: [u8; 32],
    data_ciphertext: Vec<u8>,     // postcard(ItemData)
}
```

Files written before sync have a body without the fields from `clocks` on ("body v1"); files written before retired keys lack `retired_keys` and `settings` ("body v2"), and before settings lack `settings` ("body v3"). Readers decode the full body first and, if that fails, the v1 body, treating it as having empty clocks, no tombstones, no removed slots and key epoch 0. Writers always write the full body. Both encodings are canonical postcard and cannot be confused: each leaves trailing bytes or runs short when read as the other. The file's `format_version` stays 1, since the header is unchanged and the slot AAD covers it.

The whole body is re-encrypted with a fresh nonce on every write. Per-item keys exist so that items can later be shared or synced individually without re-encrypting the vault.

```
item_key_aad  = "vault/item-key/v1"  || vault_id || item_id
item_data_aad = "vault/item-data/v1" || vault_id || item_id || u64(version) || u16(format_version)
```

`wrapped_item_key` is the AEAD of a random 32-byte item key under `vault_key`. `data_ciphertext` is the AEAD of `postcard(ItemData)` under the item key. Both use the commitment rule in 4.4. Every write of an item (`put_item`) generates a new item key and wraps it again, so a key that leaked from an older copy of the file never opens what the item says now.

`ItemData` (title, URLs, username, password, TOTP, notes, custom fields, timestamps) is specified in `docs/items.md` and is not part of this document's freeze.

The decrypted item data starts with a schema byte: 1, 2 and 3 are items
(`ItemData`, older schemas upgraded when next saved). **4 is a system
record** (design README B5): a hidden record the vault keeps for itself,
such as an activity log segment. It is never decoded as an item, so every
listing, fill, search and health check skips it, and a client cannot read,
overwrite, trash, restore, purge or move it through `vaultd`; merges,
writes and revokes copy and re-key it at the byte level like any record
(`vaultd` test `system_records_are_kept_and_never_listed`). Earlier
versions skip any record that does not decode in the same places; that is
read from their code, not yet tested with their binaries. Two devices
editing the same system record at once leave a conflict copy under a new
id, as for items; the activity log avoids this by giving each device its
own records. A shared collection's item count (`vault share ls`) counts
system records too.

### 5.1 Merging copies

Two copies of one vault (same `vault_id`), edited on different devices, merge into one (`Vault::merge`; docs/sync.md has the user-facing rules). Each writer has a random 64-bit device ID kept outside the file.

- **Clocks.** Writing an item increments the writer's counter in its clock. Deleting it moves its clock, incremented once more, to `tombstones`. Re-creating a deleted ID starts from the tombstone's clock. Clock order is the usual version-vector order: equal, before, after or concurrent.
- **Items.** For an item on both sides, the later clock wins. Concurrent clocks with equal plaintext merge silently. Otherwise the caller ranks the two plaintexts (vaultd: `modified`), with ties broken by the larger SHA-256 of the plaintext; the winner keeps the item ID and the loser is added as a new item with the caller's transformed plaintext (vaultd: " (conflict)" after the title), the loser's clock, and ID `SHA-256("vault/conflict-id/v1" || item_id || postcard(loser clock) || SHA-256(loser plaintext))[0..16]`, so every device makes the same copy. The item's clock becomes the join of both. If the clocks are equal but the plaintexts differ (two devices settled one conflict in different orders), the higher-ranked plaintext, same rule, wins on every device. An item on one side only is taken unless a tombstone's clock is at or after its clock.
- **Deletes.** Tombstones are unioned (clocks joined). After merging, any item whose clock is at or before its tombstone is removed. An edit concurrent with a delete therefore survives.
- **Records.** A record taken from the other copy is copied as is, version and ciphertext included; its AAD does not depend on the copy. If the vault keys differ, its item key is unwrapped with the other key and wrapped again under this one.
- **Slots.** `removed_slots` is unioned and every listed slot is dropped, except that the last daily-use slot is kept. When both copies hold the same vault key, slots only the other copy has are added (they wrap that key). Labels follow their slots.
- **Different vault keys** (a revoke on one side, 6.4): the copy with the higher `key_epoch` wins, ties going to the larger `HMAC(vault_key, "vault/key-order/v1" || vault_id)`. If the other copy wins, this copy takes its vault key and its exact slot list, re-wrapping every item key; its own slots not in that list are reported as dropped. If this copy wins, it keeps its key and slots and imports the other's items. Opening a copy under a different key needs a credential for one of its slots (`ParsedVault::unlock`); `ParsedVault::open_with` reports `DifferentKey` when the header MAC does not verify under the key already held.
- **Retired keys.** `retired_keys` lists a fingerprint, `HMAC(vault_key, "vault/retired/v1" || vault_id)`, of every vault key this vault has moved on from: the old key is added on each revoke and whenever a merge takes a newer key. It is unioned in every merge. A copy whose key is on this vault's list is an old copy and is refused (`RetiredKey`), whatever `key_epoch` it claims, so someone who holds an old file and a since-revoked factor cannot write a copy that undoes a revoke. Of two different keys neither of which is retired here, the other copy's wins when its list contains this key's fingerprint (it descends from it), and only copies that know nothing of each other (two revokes at once) fall back to the epoch rule above. Files written before this field (body v1 and v2) still open, with an empty list, and gain the field at their next write. Older program versions cannot open a file with the new field.
- **Counters.** `generation` and `key_epoch` become the maximum of the two; the next write increments `generation` as usual.

### 5.2 Settings

Vault-wide settings that every device should have, such as cloud sync's server and keys (docs/cloud-sync.md), live in the encrypted body as named `Setting` records. The value is opaque to `vault-core`; callers encode it (vaultd: postcard of `vault_ipc::CloudSettings` under the name `cloud-sync`). Values are inside the body's encryption and are not wrapped per item.

The setting `sends` lists the secure sends this vault made (docs/design/secure-send.md 4.1): `postcard(Vec<SentSend>)`, at most 50, never the link key or the passphrase.

```
SentSend {
    send_id: String,           // 22 base64url characters
    created: u64,              // Unix seconds
    expires: u64,              // Unix seconds
    views: u32,                // views allowed when made
    note: String,              // the sender's, at most 128 bytes
    what: Option<SentField>,   // None: typed text or a file
}
SentField { item: [u8; 16], field: String }   // field at most 64 bytes; empty: the whole item
```

The server's list is the authority on which sends are live: records it no longer has, and expired ones, are dropped. The setting merges as one value like any other, so of two devices' changes made without syncing only one is kept; a send whose record was lost is still listed and can be deleted, without its note.

- **Changes.** Setting a value stores `stamp` = the previous stamp of that name + 1 and the writer's device ID. Removing it stores an empty value the same way, so the removal is kept.
- **Merging.** For each name, the record with the higher `(stamp, device, value)` wins (compared in that order, value bytewise). Merging is commutative and idempotent; a removal beats an older value, and two changes at once settle on the same record on every device.
- **Reading.** A reader drops duplicate names (keeping the winner) and refuses a body with an empty or over-long name or an over-long value.
- **Versions.** A body without `settings` ("body v3") opens with no settings. Writers write that older encoding as long as the vault has no settings at all, so earlier program versions keep opening it; once any setting is stored (cloud sync), the body has the field and earlier versions cannot open the file, as with `retired_keys`.

### 5.3 Shared collection settings

A shared collection (3.2) keeps who is in it as settings (5.2):

- `collection`: `postcard({ signed, signature })`, where `signed` is
  `{ vault_id, key, epoch, name, owner, members, slots }`: `key` is the
  current vault key's fingerprint (the keyed hash retired keys are listed by),
  `epoch` goes up by one on each change, `owner` is the owner's fingerprint,
  `members` is `[(fingerprint, display name)]` with the owner first, and
  `slots` is `[(slot id, member fingerprint)]`, exactly the header's slots.
  `signature` is the owner's hybrid signature (ML-DSA-65 then Ed25519) over
  `postcard(signed)` with the context `secret-vault/collection/v1`.
- `member/<hex of the first 16 bytes of the fingerprint>`: that member's
  encoded public identity, for every member including the owner.

A reader refuses the collection unless the signature verifies with the stored
owner identity, `vault_id` and `key` match the file, the header's slots are
exactly `slots`, every listed member's identity is stored and matches its
fingerprint, and `owner` is the fingerprint the reader pinned when it joined.
Removing a member rotates the vault key (as in 6.4, every item re-wrapped and
the old key retired), so the new list names the new key.

A person's own vault keeps their sharing identity in `sharing-identity`
(`postcard({ seed, name })`) and the collections they are in, with each one's
pinned owner and mailbox access, in `shared-collections`.

## 6. Operations

### 6.1 Create

Generate `vault_id` and `vault_key`, enroll a password slot and a backup slot (second FIDO2 key or recovery), write the file, then test-unlock every slot before reporting success.

### 6.2 Add a slot

Requires an unlocked vault. Derive the new KEK, wrap the current `vault_key`, append the slot, recompute `header_mac`, re-encrypt the body (because `body_aad` includes `header_mac`), write, then test-unlock the new slot. No other slot changes.

### 6.3 Remove a slot (no compromise)

Delete the slot, recompute `header_mac`, re-encrypt the body, write. The vault key is unchanged. Must leave at least one daily-use slot, which `remove_slot` enforces. Keeping a backup slot (recovery, or a second key) is advice: nothing warns yet when the last one is removed.

### 6.4 Revoke a factor (suspected compromise)

1. Generate a new `vault_key`.
2. Give every item a fresh item key: decrypt each item with its old key, encrypt it again under a new random key, and wrap that key under the new vault key. Old item keys, which the revoked party may hold, then open nothing in the new file.
3. Re-wrap every remaining slot whose factor is available on this machine.
4. Device-local slots enrolled on other machines cannot be re-wrapped; they are removed and listed to the user for re-enrollment.
5. Recompute `header_mac`, re-encrypt the body, write, test-unlock.

Old copies of the file stay readable with the old factors. The UI says so.

### 6.5 Atomic write

Write to `<file>.tmp` in the same directory, fsync the file, rename over the original, fsync the directory. Only `vaultd` writes, holding an advisory lock (`flock`) on `<file>.lock`.

### 6.6 Rollback check

`vaultd` stores `(vault_id, generation)` in its private state directory after every unlock and write. If an unlocked body's `generation` is lower than the stored value, `vaultd` refuses to write and warns the user.

## 7. Recovery code

The recovery secret is 32 random bytes. It is shown once, encoded as Crockford Base32 of `secret || SHA-256("vault/recovery-check/v1" || secret)[0..4]` (36 bytes, 58 characters), in groups of six separated by hyphens. Input is case-insensitive and ignores hyphens and spaces; the checksum catches typos before any KDF runs.

## 8. Domain-separation labels

Every HKDF `info` and AAD prefix used in v1. New labels must be added here.

```
vault/slot-aad/v1      vault/kek/v1           vault/kek-recovery/v1
vault/enc/v1           vault/commit/v1        vault/header-mac/v1
vault/body/v1          vault/body-aad/v1      vault/item-key/v1
vault/item-data/v1     vault/recovery-check/v1 vault/parked-key/v1
vault/conflict-id/v1   vault/key-order/v1     vault/kek-recipient/v1
vault/identity/v1/     vault/identity-fp/v1   vault/signed/v1
secret-vault/collection/v1 (signature context)

Secure send (docs/design/secure-send.md 3; payload layout in 2.3):
vault/send-key/v1      vault/send-open/v1

Item seal (docs/design/item-reauth.md 4; envelope layout in 3.2):
vault/item-seal-kek/v1  vault/item-seal-key/v1  vault/item-seal-aad/v1

Device keys (8.2):
vault/device/v1/ (prefix)  vault/standby/v1/ (prefix)  vault/device-fp/v1
vault/standby-fp/v1  vault/device-seed-wrap/v1  vault/standby-seal/v1

Travel collections (8.5):
vault/travel-recovery/v1/kem  vault/travel-recovery-fp/v1

Activity log (8.6):
vault/log-entry/v1  vault/log-genesis/v1  vault/log-segment-id/v1
vault/log-mirror/v1

X-Wing box purposes (8.1):
vault/share-wrap/v1    vault/share-return/v1  vault/emergency-key/v1
vault/travel-restore/v1

Signature contexts open to other crates (identity::SignContext):
secret-vault/share/v1  secret-vault/share-return/v1  secret-vault/emergency/v1
secret-vault/emergency-invite/v1  secret-vault/emergency-copy/v1
secret-vault/device/v1  secret-vault/device-revoke/v1
secret-vault/device-decision/v1  secret-vault/identity-succession/v1
secret-vault/signal/v1  secret-vault/log/v1  secret-vault/log-pending/v1
secret-vault/travel-collection/v1  secret-vault/travel/v1
secret-vault/travel-approval/v1  secret-vault/travel-restore/v1
```

### 8.1 X-Wing box

A message sealed to one X-Wing public key (`vault-core::xbox`, design
README B1). `label` is the purpose's label above; `extra` is an optional
second 32-byte secret (emergency access); `bind` names the recipient and the
context, length-prefixed so that two bindings never encode the same:

```
bind = recipient_fp (32, never all zero) || u16 LE n || (u16 LE len || id){n}
       n <= 16, len <= 1024; each feature fixes which ids, in which order
```

```
(ct, ss) = X-Wing.Encapsulate(pk)                          ct: 1120 bytes
K        = HKDF-SHA256(ikm = ss [|| extra], salt = SHA-256(ct), info = label || bind)
nonce    = random(24)
commit   = HMAC-SHA256(K_commit(K), nonce)                 section 4.4
c        = XChaCha20-Poly1305(K_enc(K), nonce, pt, aad = label || aad)
box      = 0x01 || ct || nonce || commit || u32 LE len(c) || c
```

The first byte is the format version. `extra` is required for the emergency
key and refused for every other purpose. An identity only opens a box whose
`recipient_fp` is its own.

Opening refuses a box of another version, or whose length field does not match, checks the
commitment in constant time (a mismatch means another recipient, purpose,
binding or `extra`), then the AEAD tag. Plaintexts are at most 1 MiB + 4 KiB.

### 8.2 Device keys

Each installation has a device key and a standby key (design
device-management.md 3.1, `vault-core::device`), each a 32-byte seed
expanded like a sharing identity (3.2) with its own prefix:

```
part(seed, prefix, name) = HKDF-SHA256(seed, salt = none, info = prefix || name)
device:  prefix "vault/device/v1/"   names "kem", "mldsa", "ed25519"
standby: prefix "vault/standby/v1/"  names "mldsa", "ed25519"
device_fp  = SHA-256("vault/device-fp/v1"  || postcard(DevicePublic {kem, mldsa, ed25519}))
standby_fp = SHA-256("vault/standby-fp/v1" || postcard(StandbyPublic {mldsa, ed25519}))
```

A device key signs only the device, device-revoke, device-decision, log
and travel contexts, and signals of kind 2 or 3 naming the device key. A
standby key signs only `secret-vault/log-pending/v1` and signals of kind 1
naming the standby key (the frame's bytes 48 and 49, panic-lock.md 3.1).
Verifiers apply the same rules. Seeds are stored sealed (commitment AEAD,
section 4.4); the opener passes the hardware kind it expects from its own
configuration and refuses a file that claims another:

```
device-key  = "VDKEY\0\0\x01" || vault_id[16] || u64 LE device_id || hw_kind u8 ||
              u16 LE len || hw_blob || nonce[24] || commit[32] || ciphertext[32+16]
  key = HKDF(ikm = vault_key || hw_secret, salt = vault_id,
             info = "vault/device-seed-wrap/v1" || u64 LE device_id)
standby-key = "VSKEY\0\0\x01" || u64 LE device_id || hw_kind u8 || u16 LE len || hw_blob ||
              nonce[24] || commit[32] || ciphertext[32+16]
  key = HKDF(ikm = hw_secret, salt = u64 LE device_id, info = "vault/standby-seal/v1")
aad = every byte before the nonce; hw_secret = 32 zero bytes when hw_kind = 0
hw_kind: 0 none (hw_blob empty), 1 TPM, 2 Secure Enclave, 3 Android Keystore,
         4 iOS Keychain (hw_blob non-empty, at most 4096 bytes); others refused
```

A revoke changes the vault key, so the device key file is re-sealed with
the new key while both are at hand.

### 8.3 Signals

Signals (panic lock, travel restore, revocation notice) live outside the
vault file; their layout is in design panic-lock.md 3.1 and
`vault-core::signal`. Signed with context `secret-vault/signal/v1` over every
byte before the signature. Kind 1 (panic) must name and be signed by the
standby key, kinds 2 and 3 by the device key; parsing refuses any other
pairing, unknown kinds, a zero counter, a body over 4,096 bytes and trailing
bytes. A receiver accepts a counter only if `last < counter <= last + 1024`
per series (issuer, key, key epoch, kind).

### 8.4 Device registry

Setting `device/<16 hex device_id>` (section 5.2), written only by that
device: `postcard(Signed { record, sig })` where `record` is
`postcard(version 1, device_id, name (1..=64 bytes, no control characters),
platform (1 Linux, 2 Windows, 3 macOS, 4 iOS, 5 Android), created,
DevicePublic bytes, StandbyPublic bytes, key_epoch, cloud_device (16 hex or
none), local_slots (at most 16), last_seen (a multiple of 86,400))` and
`sig` is the device key's signature (context `secret-vault/device/v1`). A
reader refuses a record filed under another device's name, with bad fields,
or not signed by the device key it names (`vault-core::registry`). Every
release since 0.2.0-beta.2 opens a body with settings; earlier ones cannot.

### 8.5 Travel collections

Design travel-mode.md 3, `vault-core::travel`. A travel collection is a
vault file (sections 2 to 5) whose slots are all `RecipientHybrid`: one per
device key (member = `device_fp`, KEK as in 4.3) and exactly one recovery
slot. Its settings:

```
travel-collection   = postcard({ signed: TravelList, signature })
  TravelList = (vault_id[16], key[32] (5.1 retired-key hash), epoch u64,
                name (1..=64 bytes), owner[32] (sharing identity fp, no slot),
                devices Vec<(device_fp[32], device_id u64)>,
                slots Vec<(slot id[16], device_fp[32])> (exactly the device slots),
                recovery_slot[16])
  signature: the person's sharing identity, context secret-vault/travel-collection/v1
device/<16 hex id>  = postcard(DevicePublic), one per listed device, no others
```

A reader refuses a file that also has a `collection` setting, any other slot
kind, a slot or device key not in the signed list, or a list not signed by
the person's own identity. The recovery secret `T` is 32 random bytes shown
once as `T-` followed by a recovery code (section 7), and never stored:

```
recovery_kem_seed = HKDF-SHA256(T, salt = none, info = "vault/travel-recovery/v1/kem")
recovery_pk       = X-Wing public key from recovery_kem_seed (1216 bytes)
recovery_fp       = SHA-256("vault/travel-recovery-fp/v1" || recovery_pk)
```

The recovery slot's member is `recovery_fp`. Hiding a device removes its
slot and rotates the collection key (as 6.4); restoring adds a slot for the
device's new key without a rotation.

Own-vault settings (5.2), each `postcard(Signed { record, sig })` signed by
a device key, filed under the device it is about:

```
travel-collections            postcard(version 1, Vec<(id[16], server, mailbox 32 hex,
                              ca_cert?)> (<= 16), recovery_pk)
travel-approval/<16 hex id>   (version 1, device_id, device_fp, approved_by, at)
                              signed by approved_by, context secret-vault/travel-approval/v1
travel/<16 hex id>            (version 1, device_id, epoch, hidden ids (<= 16), since, by,
                              device_key_epoch) signed by by, context secret-vault/travel/v1
travel-restore/<16 hex id>    (version 1, device_id, clears_epoch, device_fp, by != device_id,
                              at) signed by by, context secret-vault/travel-restore/v1
```

The restore message is an X-Wing box (8.1), purpose `vault/travel-restore/v1`,
`bind = device_fp || [u64 LE device_id]`, body `postcard(version 1,
device_id, device_fp, Vec<(id[16], join ticket)>)`.

### 8.6 Activity log segments

A system record (schema byte 4) holding `postcard(SystemRecord::LogSegment {
version 1, device_id, device_fp, segment_no, first_seq, entries (1..=256),
head, sig })`, stored under item id
`SHA-256("vault/log-segment-id/v1" || vault_id || u64 LE device_id || u64 LE
segment_no)[0..16]`. Each entry is `postcard(LogEntry { seq, time, event,
ok, item, vault, client (<= 64 bytes), extra (<= 128 bytes), prev })`, at
most 512 bytes, with `prev` the previous entry's
`SHA-256("vault/log-entry/v1" || vault_id || u64 LE device_id ||
postcard(entry))`, and for the first entry
`SHA-256("vault/log-genesis/v1" || vault_id || u64 LE device_id ||
device_fp)`. `sig` is the device key's signature (context
`secret-vault/log/v1`) over `postcard(vault_id, version, device_id,
device_fp, segment_no, first_seq, entry count, head)`; the head commits to
the entries. A reader refuses trailing bytes and non-canonical encodings.
Notes made while locked are `postcard((PendingNote { time, event, ok, extra
(<= 24 bytes) }, sig))`, signed with the standby key (context
`secret-vault/log-pending/v1`) over `postcard(vault_id, device_id, note)`;
they cannot carry an item or collection id. Built in
`vault-core::actlog`.

`vaultd` writes the segments: entries go into the open segment, which is
signed and put into the vault with the next write, at lock, and 6 hours
after its oldest unwritten entry; it is sealed at 256 entries or 24 hours.
Only a record whose item id is the segment id of the device and number it
names is read as a segment. Local files in the state directory, none
synced:

- `log-head`: `postcard(segment_no, next_seq, head)`, rewritten at every
  append.
- `log-mirror`: `"VLOGM\0\0\x01"` then records `u32 LE len || key_id[16]
  || nonce[24] || commit[32] || ciphertext`, one per entry not yet in a
  written vault file. The key is `HKDF-SHA256(ikm = vault_key ||
  device_secret, salt = vault_id, info = "vault/log-mirror/v1" || u64 LE
  device_id)`, where `device_secret = HKDF-SHA256(ikm = device key seed,
  info = "vault/device/v1/" || "log-mirror")` (8.2), so the vault key
  alone does not open it; used with
  the commitment construction of 4.4 (`K_enc`, `K_commit`); AAD
  `"vault/log-mirror/v1" || u64 LE device_id || u64 LE seq`; plaintext
  `postcard(LogEntry)`. `key_id` is the first 16 bytes of the vault key's
  retired-key fingerprint (`HMAC(vault_key, "vault/retired/v1" ||
  vault_id)`). Records are consecutive entries; the reader finds the
  first `seq` from `log-head` (its `next_seq` minus the record count) or
  the vault's next `seq`. At most 4,096 records. Removed after a write
  that holds them. A file without the magic is renamed `log-mirror.bad`
  (kept, not read) and logged; a file that cannot be read is left alone.
- `log-pending`: `"VLOGP\0\0\x01" || u64 LE dropped` then signed notes,
  each `u32 LE len || postcard((PendingNote, sig))` (at most 8,192
  bytes), at most 1,000 (older ones are dropped and counted). Removed at
  unlock only after the standby key checked the notes and they were
  mirrored; kept for a later unlock when the standby key does not open.
- `log-settings`: the privacy settings this device applied, in the
  setting's encoding below.

At unlock the mirror, then the notes are appended to the chain. A note
becomes an entry with its own time, no item, no collection, no client,
and `extra = 0xFF 'L' || note.extra` ("recorded while locked").

`extra` by event: unlock and failed unlock: one factor kind byte
(1 password, 2 FIDO2, 3 TPM, 4 phone passkey, 5 recovery code, 6 quick
unlock). Lock: one reason byte (1 idle, 2 suspend or screen lock, 3
panic, 4 by hand, 5 `vaultd` stopped). Settings changed: the first 8 bytes
of SHA-256 of the setting name; for the log's own setting, then the old
and the new values, each `u8 full_detail || u16 LE keep_days` (14 bytes).
Log cleared: 16 bytes `u64 LE was || u64 LE now` for a rollback of
this device's own log (`log-head` ahead of the vault), or 9 bytes `kind ||
u64 LE count` with kind 1 pending notes dropped, 2 pending notes refused
(signature), 3 mirror records that did not open, 4 `log-head` missing
(count = the next seq taken up from the vault), 5 mirror file set aside
(count = its size).

Numbering: a device never reuses a segment id or a seq. A new segment
gets a number above every record filed under the device (records that do
not verify count only up to 2^20 above what the device knows it wrote) and
above `log-head`'s. When no filed record verifies with the device's key
(the key changed) the chain carries on from `log-head`, or after the
highest seq a filed record claims (up to 2^28 past `log-head`). When
`log-head` is ahead of the vault after the mirror is read (a rollback),
the open segment is closed and a new one starts at `log-head`'s `next_seq`
with `prev = log-head.head`; the lost entries show as a gap.

Privacy settings: vault setting `activity-log`, `postcard(LogSettings {
version 1, full_detail: bool, keep_days: u16 })` with `keep_days` 30, 90
or 365; any other value reads as the default (full detail, 90 days). This
is what a device last *set*; each device applies, from it, only what logs
more or keeps longer than what it applied before (kept in `log-settings`);
less detail or a shorter time is applied on a device only when its user
confirms it there with a full unlock method, and is set only that way.

## 9. Test vectors

`vault-core` pins a golden file built from a deterministic random source (`golden_file_is_stable`): any change to its length or SHA-256 is a format change. The same file as written with a v1 body is kept in `src/testdata/body-v1.svault` and must keep opening (`body_v1_files_still_open`). Still to add as standalone hex vectors:

- KEK derivation for each factor type with fixed inputs (FIDO2 and TPM using fixed `hw_key` values).
- Commit and AEAD for a fixed key, nonce and AAD.
- A complete minimal vault file (one password slot, one recovery slot, two items) as hex, with every intermediate key.
- Negative vectors: tampered header, swapped item, wrong UV mode, out-of-bound KDF parameters, rolled-back generation, wrong recovery checksum.

## 10. Open items

- Confirm `postcard` 1.x encoding stability guarantees across minor versions (verify), or pin the exact version in `Cargo.lock` and keep a golden-file test.
- TPM blob: `u16 LE len || marshalled TPMT_PUBLIC || TPM2B_PRIVATE`, sealed under a transient ECC P-256 storage key from the standard template in the owner hierarchy (`crates/vaultd/src/hw/tpm.rs`). Decided; compare with `systemd-cryptenroll` before freezing.
