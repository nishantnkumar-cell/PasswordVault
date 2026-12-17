# Per-item re-authentication

Status: **Ask again built** (slice 1: the grant table, every release path
checks, `SetItemReauth`, `vault item reauth`, the GUI toggle). **Sealing still
designed**, not built. Index and shared building blocks:
[README.md](README.md).

Status: **Seal core built** — `crates/vault-core/src/seal.rs` (envelope, KEKs, binding checks, vectors); `vaultd` wiring (plan steps 1, 3, 4) not built yet. Index and shared building blocks: [README.md](README.md).

Some items (a bank login, a crypto wallet seed, the email account that
resets everything else) should need a fresh check every time, even while
the vault is open: Touch ID, Windows Hello, a FIDO2 security key, or the
master password.

## 1. Decision: policy, encryption, or both

| | **Ask again** (policy) | **Sealed** (extra key) |
| --- | --- | --- |
| How | `vaultd` refuses to release the item's secret fields until a fresh check in its own window | The secret fields are encrypted under an extra key that needs a FIDO2 security key (hmac-secret) or a phone passkey's PRF output |
| Factors | Touch ID, Windows Hello, FIDO2 (UV), master password | FIDO2 security key, phone passkey with PRF (on phones) |
| Protects against | Someone at an unlocked, unattended computer; a paired client or malware using one (A3) to read the item without the person noticing | The above, **plus** anyone who gets the vault key without the security key: a memory dump of an unlocked `vaultd` (A4), a thief who learned the master password and has the file (A1), a person with the recovery code |
| Does not protect against | Anyone with the vault key (A4 memory, password + file) | Someone with the vault key **and** the security key and its PIN |
| Cost | None | Each read needs the key plugged in or tapped; losing the key loses the item unless a second key was added; the item cannot be read on a device without FIDO2 support |
| Works on | Every platform | Desktop with USB/NFC keys; phones with a passkey PRF or NFC key |

Touch ID and Windows Hello cannot seal portably: in this project Windows
Hello is a consent check (`UserConsentVerifier`, docs/windows.md) and Touch
ID guards a key that exists on one Mac only, so a sealed item would not open
on the person's other devices. The master password is already part of every
daily slot's KEK, so sealing under it would only add protection against
someone holding the vault key but not the password (a memory dump) — real
but narrow, and it would make every read pay an Argon2id run.

**Recommendation**: both, as two levels the person chooses per item:

1. **Ask again** (default when the person turns re-authentication on):
   policy, any of the four factors.
2. **Seal with a security key** (an option under it, for the few items that
   matter most): cryptographic, FIDO2 hmac-secret or passkey PRF, with
   Ask again's checks on top. At least two keys are required when sealing
   (the app refuses one, as for a vault with a single FIDO2 slot), so losing
   one key does not lose the item.

## 2. User-visible behaviour

- Item → *More* → **Ask before showing** → *Ask again* or *Seal with a
  security key*; a lock icon on the item in lists.
- Listing, search and URL matching still work: titles, usernames, URLs and
  kinds stay readable with the vault (they are not secret fields).
- Reading a password, TOTP code, notes, card number, hidden custom field,
  SSH/OpenPGP key or passkey of such an item, filling it, or exporting it
  opens `vaultd`'s own approval window: "Show *Bank* (password)? Use Touch
  ID / Windows Hello / your security key / your master password." For a
  sealed item only the security key is offered.
- A successful check gives a **grant** for that item to that client for 60
  seconds (configurable 0 to 300; 0 = every single read). The grant ends on
  lock.
- Sealed items show "sealed" on devices without a usable FIDO2 path and on
  older versions.
- `vault health` cannot check a sealed item's password; it lists it as
  "sealed, not checked" (vault-health.md).

## 3. Data formats

Everything lives inside the existing item schema 3 (docs/items.md), in
hidden custom fields, the same way trash and password history are kept, so
older versions open and keep these items.

### 3.1 Ask again

Custom field `Vault reauth` (kind Hidden), value `"1"`. `vaultd` leaves
`Vault …` fields out of `GetItem` (as today) and never lets a client set or
clear this one except through `SetItemReauth`.

### 3.2 Sealed

The item's secret fields are cleared (`password`, `totp`, `notes`, `card`,
`identity`, hidden custom fields, `key`) and moved into a sealed envelope
stored in custom field `Vault sealed` (kind Hidden), value base64url (no
padding) of:

```rust
struct SealedItem {
    version: u8,                   // 1
    seal_id: [u8; 16],             // random per sealing
    salt: [u8; 32],                // random per sealing
    keys: Vec<SealKey>,            // 2..=4 security keys
    nonce: [u8; 24],
    commit: [u8; 32],
    ciphertext: Vec<u8>,           // AEAD of postcard(SealedFields), padded to 256-byte multiple
}
struct SealKey {
    credential_id: Vec<u8>,        // <= 1023
    rp_id: String,                 // <= 253, fixed "secret-vault.local" for keys, the passkey RP for PRF
    prf_input: [u8; 32],           // random
    wrapped: [u8; 48],             // K_item wrapped under this key's KEK
    nonce: [u8; 24],
    commit: [u8; 32],
}
struct SealedFields {
    item_id: [u8; 16],             // binds the envelope to its item
    kind: ItemKind,
    urls: Vec<UrlEntry>,           // copy of the item's URLs at sealing time
    password: String,
    totp: Option<TotpConfig>,
    notes: String,
    card: Option<Card>,
    identity: Option<Identity>,
    hidden_fields: Vec<CustomField>,
    key: Option<KeyData>,
}
```

Size for two keys and a typical login: about 600 bytes, 800 as text.

## 4. Keys and labels

```
hw_i     = hmac-secret(credential_i, salt1 = SHA-256("WebAuthn PRF" || 0x00 || prf_input_i)), UV required
KEK_i    = HKDF(ikm = hw_i, salt = salt, info = "vault/item-seal-kek/v1" || seal_id || credential_id_i)
K_item   = getrandom(32)                                    (one per sealing)
wrapped_i = AEAD(K_enc(KEK_i), nonce_i, K_item, aad = "vault/item-seal-key/v1" || seal_id || u8(i))
ciphertext = AEAD(K_enc(K_item), nonce, postcard(SealedFields),
                  aad = "vault/item-seal-aad/v1" || seal_id || salt)
```

Commitments as format.md 4.4 for both layers. The FIDO2 salt construction is
the WebAuthn PRF one already used for `PasswordFido2` slots (format.md 4.2),
so a phone passkey with PRF yields the same secret.

New labels: `vault/item-seal-kek/v1`, `vault/item-seal-key/v1`,
`vault/item-seal-aad/v1`.

Why not mix in the vault key: the sealed envelope sits inside the item,
which the vault key already encrypts, so an attacker needs both anyway; and
a vault key rotation (format.md 6.4) re-keys items at the byte level and
must not need the security keys.

## 5. Protocol

### 5.1 Seal

1. The item is open in `vaultd`; the person picks two or more keys
   (registered FIDO2 credentials for the vault, or new ones made here with
   `credProtect` level 2+ and UV required).
2. For each key: random `prf_input`, get `hw_i` (touch + PIN), wrap
   `K_item`.
3. Build `SealedFields` from the item, encrypt, store `Vault sealed`, clear
   the secret fields, write `Vault reauth = "1"` too, save. Zeroize.
4. Test-unseal with one key before reporting success.
5. **Older copies still hold the item in the clear** (inside the vault's
   encryption, but without the seal): `vaultd` snapshots, cloud-folder
   conflict copies, the synced copy's earlier versions, Cloudflare's
   point-in-time recovery of the mailbox, the sync service's version
   history, and any `vault backup` file. Someone with one of them and the
   master password reads the item without the security key. So, after
   sealing an item that already existed:
   - every device deletes its own `vaultd` snapshots older than the sealing
     at its next unlock (a synced setting `purge-before` with the time tells
     them), and the conflict copies in the sync folder that are older;
   - the app says plainly which copies it **cannot** remove: backups made
     with `vault backup` or by other tools, the sync service's version
     history (with a link to how to clear it for OneDrive, Dropbox, Google
     Drive and iCloud), Cloudflare's point-in-time recovery window
     **(verify: 30 days)**, and any copy on a device that is lost or
     offline;
   - it **asks the person to change the item's secret** at the website or
     service now ("Sealing protects the new password; the old one is in older
     copies"), opens `.well-known/change-password` (vault-health.md 6), and
     keeps a reminder on the health page until the password is changed
     (a hidden field `Vault sealed after` with the time, cleared when the
     password changes).
   A newly created item that is sealed before its first save has no older
   copies, and none of this is needed.

### 5.2 Read (sealed)

1. Client asks for a secret field; `vaultd` checks the grant; if none, shows
   its window and runs FIDO2 with the keys listed.
2. Unwrap `K_item`, decrypt, check `item_id` equals this item's id and
   `urls` equal the item's current URLs and `kind` its kind — otherwise
   refuse with "this sealed item was altered" (stops an attacker with the vault
   key from moving a sealed envelope onto an item with a different website, to
   have the bank password filled on their site).
3. Release only the asked field; keep `K_item` for the grant period in
   locked memory, then zeroize.

### 5.3 Edit

Editing a sealed item's secret fields needs an unseal; the item is
re-sealed with a **new** `seal_id`, `salt`, `K_item` and fresh `prf_input`s
(new FIDO2 calls) on save. Editing title or username needs nothing. Editing
URLs needs an unseal (they are bound in the envelope).

### 5.4 Ask again

`GetItem`, `GetForFill`, `TotpForFill`, `CardForFill`, SSH and OpenPGP
signing with the item's key, `PasskeyGet`, `ExportVault` (per item), and the
Secret Service all check the grant. Autofill of such an item always opens the
window, even with a grant, unless the person turned "fill without asking
again within 60 s" on.

## 6. Compatibility with older versions

- Older versions show `Vault reauth` and `Vault sealed` as hidden custom
  fields of the item (`ItemData::is_reserved_field`, item.rs, knows only
  `Vault trashed` and `Vault old password …`, so the names are visible in
  their editors and a person editing there can delete them), and **do not
  enforce** Ask again. Someone who installs an older version can therefore read an
  Ask-again item without the check. A sealed item stays sealed: the older
  version sees an empty password and an unreadable field.
- An older version that edits a sealed item and types a new password stores
  it in the clear field. The new version then sees both a clear secret and a
  seal and asks: "This item was changed by an older version; seal the new
  password?"
- Merges and revokes treat the item as any other.

## 7. Threat model

| Actor | Attack | Protection | Residual risk |
| --- | --- | --- | --- |
| Person at an unlocked, unattended computer | Reads the bank password | Ask again | Someone who also knows the master password or has the person's finger/face |
| A3 malware using a paired client | Reads the item silently | Approval window drawn by `vaultd`; grants are per client | A user who approves without reading |
| A4 memory dump of `vaultd` while unlocked | Vault key | Sealed items need the security key | Items read during the grant (key in memory); Ask-again items (policy only) |
| A1 thief with file and master password | Opens the vault | Sealed items need the security key | Ask-again items |
| Attacker with the vault key | Moves a sealed envelope to an item with their URL | `item_id`, `kind` and `urls` bound inside the envelope | None |
| Attacker with the vault key | Strips `Vault reauth` | They already have everything not sealed | Accepted |
| A1 with an older copy (snapshot, backup, sync history, Cloudflare recovery) and the password | Reads a sealed item as it was before sealing | Snapshots and conflict copies purged on every device; the person is told which copies remain and asked to change the secret (5.1 step 5) | Copies outside the app's reach until the secret is changed |
| Downgrade to an older version | Ask again ignored | Release notes; A3 cannot install software as root | Accepted (stated in section 6) |
| Lost security key | Item unreadable | Two or more keys required | Losing all keys loses the item; the app reminds yearly to test each key |
| A6 quantum | — | hmac-secret is symmetric; KEK/AEAD symmetric | CTAP PIN protocol on the USB link (as format.md A6 FIDO2 row) |

## 8. Quantum safety

Sealing is symmetric: the security key's hmac-secret output (HMAC-SHA-256
inside the key), HKDF-SHA256, XChaCha20-Poly1305 with commitment. The CTAP2
PIN/UV protocol uses ECDH P-256 between computer and key, so a recorded USB
or NFC trace could be opened by a quantum computer later, revealing the
hmac-secret output for that `prf_input` — the same accepted bus risk as the
FIDO2 slot (threat-model.md A6). Ask again involves no cryptography.

## 9. Failure and recovery cases

| Case | Behaviour |
| --- | --- |
| One security key lost | Unseal with another, re-seal with a new pair |
| All keys lost | The sealed fields are lost; the app says so when sealing and requires two keys |
| Device without FIDO2 (some phones) | "Sealed: open on a device with your security key" |
| Envelope damaged | "This sealed item is damaged"; the rest of the item still works |
| Grant timer and lock | Lock ends all grants and zeroizes `K_item` |

## 10. Tests

- Vectors: fixed `hw_i`, `seal_id`, `salt`, `K_item` → envelope bytes.
- Sealing an existing item: snapshots older than the sealing are gone on
  every device after its next unlock (two simulated devices); conflict
  copies older than it are removed; the change-password prompt and the
  health reminder appear, and clear when the password changes; sealing a new
  item before its first save shows no prompt.
- Binding: envelope moved to another item, URL changed, kind changed → refused.
- Every release path checks the grant (table-driven test over IPC requests
  that return secrets; a new request without a grant check fails the test).
- Older-version simulation: the item decoded by the current release's
  `ItemData` decoder keeps both fields through an edit of the title.
- Fuzz the `SealedItem` decoder.

## 11. Implementation plan

1. **Ask again** (built) — `crates/vaultd/src/daemon.rs` (grant table, checks on
   every release path), `crates/vaultd/src/approve.rs` (window with factor
   choice), `vault-ipc` (`SetItemReauth`), CLI `vault item reauth ID on|off`,
   GUI toggle.
2. **Seal core** — `crates/vault-core/src/seal.rs` (new): envelope, KEKs,
   binding checks; vectors.
3. **Seal in vaultd** — FIDO2 calls through `crates/vault-hw/src/fido2.rs`
   and `webauthn.rs` (Windows); `SealItem`, `UnsealItem`.
4. **Phones** — passkey PRF path in `crates/vault-mobile/src/passkeys.rs`
   and `mobile/`.

## 12. Open questions

- Should Ask again be **on by default** for some kinds (cards, SSH keys,
  items with "bank" in the URL), or always the person's choice?
- Is 60 seconds the right grant length?
- Should sealing also accept the **recovery code** as an emergency key
  (wrapped with `KEK` from the recovery secret)? It would make the item
  recoverable after losing all security keys, at the cost of making the
  recovery code a way in.

Decided (README.md): the recovery code does not open sealed items; two security keys are required.
