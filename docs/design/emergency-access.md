# Emergency access

Status: **Slice 1 built** — the box, package and copy types, the copy
builder with its allow-list, vectors and the contents test are in
`crates/vault-core/src/emergency.rs`; the rest (server, client, owner and
grantee sides, CLI, GUI, phones, docs) is designed, not built. Index and
shared building blocks: [README.md](README.md).

A trusted person (the **grantee**) can ask for access to the owner's vault.
If the owner does not refuse within a waiting period (30 days), the
grantee gets a read-only copy of the items in the whole vault or in chosen
shared collections.
For the case where the owner has died, is in hospital, or cannot be reached.

> **Box binding.** Where this document writes a binding as `a || b`, it means
> `Bind { recipient_fp, ids }` of [format.md](../format.md) 8.1: the
> recipient's fingerprint goes in `recipient_fp`, the other values in `ids`
> in the order written, fixed-size numbers as little-endian bytes.

## 1. User-visible behaviour

**Owner, setting up** (Settings → Emergency access → *Add a person*, or
`vault emergency add CARD --wait 30d --scope vault|collections ID... [--no-keys]`):

- Needs cloud sync (the waiting period runs on the owner's own sync server)
  and the grantee's sharing card, checked by reading safety codes aloud as
  for family sharing.
- Chooses the **waiting period** (30 to 90 days, default 30; the app refuses
  less, decision 2 in README.md) and the **scope**:
  the whole vault, or one or more shared collections the owner owns.
- At most 5 grantees, each acting alone (no two-person rule) and read-only.

**Grantee**: their app shows "Asha named you as an emergency contact (wait 30
days)". Nothing else is readable. *Request access* starts the timer.

**Owner, when asked**: every device of the owner shows a red banner on the
next unlock and on the Sync page, the phone apps on open, and `vault status`
prints it: "Ravi asked for emergency access on 8 Dec; it opens on 7 Jan
unless you refuse." Buttons: **Refuse**, **Allow now**, **Remove Ravi**.

**After the wait**: the grantee's app downloads the **emergency copy** (a
read-only copy of the items in scope, made by the owner's devices, section
3) and shows it as "Asha's vault (emergency copy, made 3 Jan)". They can
view, copy, fill and export those items. They never get a key to the vault
itself, so they cannot change it, sign as the owner, or use the owner's
sync server. The copy is as current as the owner's last online session
(section 5.5). The owner's devices show "Ravi has had emergency access since
7 Jan".

**Removing a grantee** deletes their grant, package and copy on the server.
No key rotation is needed, since they never held a key.

## 2. Where the timer can be enforced: options

The server and the Cloudflare Worker are untrusted for confidentiality
(threat-model.md A7). The question is who decides that the wait is over.

| Option | How | Can the server read? | Can the server release early? | Works if the owner is gone? | Verdict |
| --- | --- | --- | --- | --- | --- |
| A. Server holds everything wrapped to the grantee, releases after the delay | Package sealed to grantee's X-Wing key, server hands it over at the deadline | No | Yes, and the grantee could also take it before asking if it were given to them | Yes | Acceptable, but a leaked package is final |
| **B. Split release (recommended)** | The package (the key of the emergency copy) is sealed under `HKDF(X-Wing secret for the grantee ‖ R)`. The server keeps `R` and releases it at the deadline | No: it lacks the grantee's X-Wing secret | Yes (the server decides time) | Yes | Recommended |
| C. Owner's devices pre-wrap and release | A grantee's request goes to the owner's devices; an owner device releases after the delay | No | No | **No**: a locked, lost or destroyed device never releases. Defeats the purpose | Rejected |
| D. Time-lock puzzle (RSW repeated squaring) | Package locked by a puzzle that takes ~30 days of sequential work | No | n/a | Yes | Rejected: RSA-group puzzles fall to a quantum computer; the work cannot be cancelled by refusal; timing varies 10× with hardware |
| E. Public time-lock beacon (drand/tlock) | Encrypt to a future round of a threshold BLS beacon | No | No (only if the beacon network colludes) | Yes | Rejected: BLS pairings are not post-quantum, a third party, and no refusal |
| F. Owner check-in ("dead man's switch") | Owner devices must check in every N days, else release | No | Yes | Yes | Compatible with B as a later option, not instead |

What an untrusted server **can** do under B: release `R` early (so the grantee
gets access before the wait ends, or despite a refusal); hide the request
from the owner's devices; refuse to release (denial); delete the grant; tell
when requests and releases happen. What it **cannot** do: read the vault or
the package, give access to anyone but the grantee, or change the package
(it is signed by the owner).

Under B a **leak of the server's storage alone** discloses nothing, and a
compromise of the grantee's sharing identity alone discloses nothing before
release: both halves are needed. This is strictly stronger than A at no
extra cost to the user.

Recommendation: **B**, with the owner's devices as the alarm (they show the
pending request) and the owner's refusal recorded on the server. The owner
must understand: the waiting period is enforced by their own server, so
anyone controlling that server (their Cloudflare account, their Docker host)
together with the grantee can skip it.

## 3. What the grantee receives: a read-only copy, not keys

The owner chose read-only access (README.md, decision 2), and it is made
real cryptographically, not by the grantee's app:

- The grantee never receives the vault key, an item key, a collection key,
  a slot secret, a mailbox token or the owner's sharing identity. Their app
  could not write to the vault, sign as the owner, or touch the owner's
  server even if it were modified.
- Instead the owner's devices keep an **emergency copy**: a separate file,
  encrypted under a `copy_key` that only the package carries, holding the
  **items** in scope and nothing else. It is built from an **allow-list** of
  item fields (section 4.3), so no future field reaches it by accident.
- **Never in the copy**: anything stored as a vault setting (cloud-sync
  server, `admin_key` and `api_token`; the sharing-identity seed; split
  recovery and emergency secrets; the device registry; travel and send
  records), any device or standby key, any slot or recovery secret, system
  records (activity log), and sealed envelopes (item-reauth.md; a sealed
  item appears with its title and "sealed, not included").

The price: the copy is only as current as its last refresh by an owner
device (section 5.5).

## 4. Data formats

### 4.1 Grant record in the owner's vault

Setting `emergency/<32 hex grant_id>` (format.md 5.2):

```rust
struct EmergencyGrant {
    version: u8,                   // 1
    grant_id: [u8; 16],            // random
    grantee: Vec<u8>,              // grantee's encoded PublicIdentity (3200)
    grantee_name: String,          // <= 64
    scope: Scope,                  // Vault | Collections(Vec<[u8; 16]>)  (<= 16 ids, owned collections only)
    include_keys: bool,            // include SSH and OpenPGP private keys in the copy (default true)
    wait_secs: u32,                // 2 592 000 (30 days) ..= 7 776 000 (90 days)
    copy_key: [u8; 32],            // current copy key; new on every package_epoch
    package_epoch: u64,            // +1 every time the package is rebuilt
    copy_seq: u64,                 // +1 on every copy upload
    copy_made: u64,                // time of the copy now on the server
    created: u64,
}
```

About 3.4 KB, within the 16 KiB setting limit. `copy_key` is a vault secret
like any other: whoever holds the vault key can already read every item.

### 4.2 Package (plaintext, inside the box)

```rust
struct EmergencyPackage {
    version: u8,                   // 1
    grant_id: [u8; 16],
    owner_fp: [u8; 32],
    grantee_fp: [u8; 32],
    package_epoch: u64,
    issued: u64,
    wait_secs: u32,
    copy_key: [u8; 32],
}
```

That is the whole package: one symmetric key and its context.

### 4.3 Emergency copy

Plaintext, `postcard`, then `u32 LE` length and zero padding to the next
64 KiB:

```rust
struct CopyPlain {
    version: u8,                   // 1
    grant_id: [u8; 16],
    copy_seq: u64,
    made: u64,
    vaults: Vec<CopyVault>,        // the owner's vault and/or chosen owned collections
}
struct CopyVault {
    vault_id: [u8; 16],
    kind: u8,                      // 1 = owner's vault, 2 = owned shared collection
    name: String,
    items: Vec<CopyItem>,
}
struct CopyItem {                  // built field by field (allow-list), never by copying ItemData
    item_id: [u8; 16],
    kind: ItemKind,
    title: String, username: String, password: String,
    urls: Vec<UrlEntry>, totp: Option<TotpConfig>,
    card: Option<Card>, identity: Option<Identity>,
    fields: Vec<CustomField>,      // user fields only: every reserved `Vault …` field is dropped
    notes: String, created: u64, modified: u64,
    key: Option<KeyData>,          // only when include_keys
    sealed: bool,                  // true: secret fields left empty
}
```

Trashed items and password history are left out. Stored form:

```
EmergencyCopy = postcard({
    version: u8,                   // 1
    grant_id: [u8; 16],
    package_epoch: u64,
    copy_seq: u64,
    made: u64,
    nonce: [u8; 24],
    commit: [u8; 32],
    ciphertext: Vec<u8>,           // AEAD(K_enc(copy_key), nonce, padded CopyPlain, aad below), <= 4 MiB
    sig: Vec<u8>,                  // owner's hybrid signature over postcard of the fields above,
})                                 // context secret-vault/emergency-copy/v1
aad = "vault/emergency-copy/v1" || grant_id || u64(package_epoch) || u64(copy_seq) || u64(made)
```

### 4.4 Sealed package (what the server stores)

```
SealedPackage = postcard({
    version: u8,                   // 1
    grant_id: [u8; 16],
    package_epoch: u64,
    owner: Vec<u8>,                // owner's encoded PublicIdentity
    xwing_ct: [u8; 1120],          // X-Wing.Encapsulate(grantee's kem key)
    nonce: [u8; 24],
    commit: [u8; 32],
    ciphertext: Vec<u8>,           // AEAD of postcard(EmergencyPackage), padded to 1 KiB
    sig: Vec<u8>,                  // owner's hybrid signature, 3373 bytes
})
```

`sig` covers `postcard` of every field before it, context
`secret-vault/emergency/v1`.

### 4.5 Server state (in the owner's mailbox Durable Object)

```
emergency(grant TEXT PRIMARY KEY,        -- 32 hex
          grantee_token TEXT NOT NULL,   -- SHA-256 hex of the grantee's 256-bit token
          wait INTEGER NOT NULL,         -- seconds, 2 592 000 ..= 7 776 000
          release_secret BLOB NOT NULL,  -- R, 32 bytes
          package BLOB NOT NULL,         -- SealedPackage, <= 8 KiB
          package_epoch INTEGER NOT NULL,
          copy_seq INTEGER NOT NULL,     -- of the stored copy; 0 = none yet
          state TEXT NOT NULL,           -- idle | pending | refused | released
          requested INTEGER, opens INTEGER, refused INTEGER, released INTEGER,
          next_reminder INTEGER,
          events TEXT NOT NULL)          -- JSON list of the last 32 state changes
emergency_copy(grant TEXT, i INTEGER, data BLOB, PRIMARY KEY (grant, i))   -- 1 MiB chunks, <= 4 MiB
```

API (all `Cache-Control: no-store`):

| Call | Who | Does |
| --- | --- | --- |
| `POST /v1/m/<id>/emergency/<grant>` | owner device token | **Create** only (409 if it exists): `{grantee_token_hash, wait, release_secret, package, package_epoch}`; state `idle` |
| `PUT /v1/m/<id>/emergency/<grant>/package` | owner device token | **Rebuild**: replace `release_secret`, `package`, `package_epoch` (must be higher). `state`, `requested`, `opens`, `refused`, `released` are **kept**: a pending request keeps its deadline |
| `PUT /v1/m/<id>/emergency/<grant>/copy` | owner device token | Replace the copy; `copy_seq` must be higher than the stored one |
| `PUT /v1/m/<id>/emergency/<grant>/wait` | owner device token | Change `wait` (>= 30 days); does not move the `opens` of a pending request |
| `GET /v1/m/<id>/emergency` | owner device token | List grants with state, times, `package_epoch`, `copy_seq` (no secrets) |
| `POST /v1/m/<id>/emergency/<grant>/refuse` | owner device token | `pending` → `refused` |
| `POST /v1/m/<id>/emergency/<grant>/allow` | owner device token | `pending` → `released` now |
| `DELETE /v1/m/<id>/emergency/<grant>` | owner device token | Delete the grant, `R`, package and copy |
| `GET /v1/m/<id>/emergency/<grant>/package` | grantee token | The sealed package (useless without `R`) |
| `POST /v1/m/<id>/emergency/<grant>/request` | grantee token | `idle`/`refused` → `pending`, `opens = now + wait`; a refusal blocks new requests for 24 h |
| `GET /v1/m/<id>/emergency/<grant>/release` | grantee token | `R` once `state = released` or `now >= opens` (then sets `released`); 403 with `opens` otherwise |
| `GET /v1/m/<id>/emergency/<grant>/copy` | grantee token | The copy, only once released (defence in depth: it is encrypted anyway) |

A grantee token is accepted on the four grantee routes only; it is not a
device token, so it cannot read, write or watch the mailbox, list devices,
make join tickets or post signals. The server refuses a `wait` under
2 592 000 seconds (30 days) or over 7 776 000; the grantee's app shows the
signed `wait_secs` from the package and invite, and warns if
`opens - requested` reported by the server is shorter.

**Timer storage over 30 days.** A request's deadline lives in the
`emergency` row (`requested`, `opens`), in the Durable Object's SQLite
storage, so it survives evictions, Worker updates and restarts; nothing
depends on the object staying in memory for 30 days. A Durable Object has
**one** alarm, so it is set to the earliest of every pending grant's `opens`
and `next_reminder`, and re-armed after each firing. The alarm is only a
convenience: `release` compares `now` with the stored `opens` itself, so a
missed or late alarm cannot release early or hold access back. Docker
(workerd) keeps alarms in the same storage **(verify across container
restarts)**; `vault-server` stores the deadline in its database and
re-checks pending grants at start-up and every minute. Storage cost is a few
hundred bytes per grant plus the copy.

**Reminders during the 30 days.** The project has no push service, so the
server cannot notify a device that is not connected. Instead:

- the watch WebSocket sends
  `{"emergency": {"grant": "...", "state": "pending", "opens": n}}` at
  connect and at each reminder time (`next_reminder`: days 7, 14, 21, 28 and
  29 after the request); `vault-sync` writes `cloud/emergency.status`, which
  `vaultd` reads like `helper.status`;
- `vaultd` shows the red banner on **every** unlock while a request is
  pending, and the desktop app raises a system notification at request time
  and on days 7, 14, 21, 28 and 29 (as soon as it next runs after each), with
  the days left;
- phone apps show the banner and a local notification when next opened, and
  schedule local notifications for the same days (local notifications need
  no server);
- `vault status` prints it;
- if no owner device has fetched the pending state within 7 days of the
  request, the next device that does shows it as urgent ("pending for 9
  days, opens in 21 days").

A long wait trades speed of access in a real emergency for many chances to
see and refuse an unwanted request.

## 5. Keys and protocol

### 5.1 Derivations

```
(xwing_ct, ss) = X-Wing.Encapsulate(grantee.kem)
R              = getrandom(32)                    new on every package rebuild
K              = HKDF(ikm  = ss || R,
                      salt = grant_id,
                      info = "vault/emergency-key/v1" || owner_fp || grantee_fp || u64(package_epoch))
package ct     = AEAD under K with the commitment rule (format.md 4.4),
                 aad = "vault/emergency-aad/v1" || grant_id || u64(issued) || u64(package_epoch)
copy_key       = getrandom(32)                    new on every package rebuild
copy ct        = AEAD under copy_key, commitment rule, aad as 4.3
grantee_token  = getrandom(32), base64url; server stores SHA-256
```

Labels: `vault/emergency-key/v1`, `vault/emergency-aad/v1`,
`vault/emergency-copy/v1`; signature contexts `secret-vault/emergency/v1`,
`secret-vault/emergency-copy/v1` and `secret-vault/emergency-invite/v1`.

### 5.2 Set up (owner)

1. Fresh factor proof. Check the grantee's card and the voice check of
   safety codes.
2. Make `copy_key`, `R`; build the package, seal (5.1), sign.
3. `POST` the grant with the `grantee_token` hash, `wait`, `R`, the sealed
   package.
4. Build the first copy (4.3), sign, `PUT …/copy`.
5. Store `EmergencyGrant` in the vault; zeroize `R`, `ss`, `K`.
6. Give the grantee an **invite**: `sveinv1.` + base64url of
   `postcard({ server, mailbox, grant_id, grantee_token, ca_cert, owner: PublicIdentity, owner_name, wait_secs, sig })`,
   `sig` by the owner with context `secret-vault/emergency-invite/v1`.
   It is a bearer secret for the four grantee routes only; send it by any
   private channel. The grantee's app verifies the signature, checks the
   owner's safety code against the one exchanged, and stores the invite in
   the setting `emergency-for/<grant hex>` in the grantee's vault.

### 5.3 Request and release (grantee)

1. *Request access*: `POST …/request`. The app shows the opening date.
2. At or after `opens`: `GET …/package`, `GET …/release`, `GET …/copy`.
3. Verify the package's `sig` with the stored owner identity; `grant_id`
   and `package_epoch` match; open the box with the grantee's identity and
   `R`; get `copy_key`.
4. Verify the copy's signature, `grant_id` and `package_epoch`; check the
   commitment; decrypt; check `copy_seq` is not lower than any seen before.
5. Show it read-only as "Asha's vault (emergency copy, made 3 Jan)", stored
   in the grantee's own vault as setting `emergency-for/<grant hex>` (the
   package) plus the decrypted copy in a separate read-only file next to the
   grantee's vault, encrypted under the grantee's vault key. Later copies
   (if an owner device is still refreshing) are fetched on request.

### 5.4 Refuse, allow, remove (owner)

- Refuse: any owner device, unlocked, `POST …/refuse`. Logged locally
  (activity-log.md).
- Allow now: `POST …/allow`.
- Remove: `DELETE` the grant (package, `R` and copy go with it). No vault
  key rotation is needed: the grantee never held a vault, item or collection
  key. A grantee who was already released keeps the copy they downloaded.

### 5.5 Keeping it current

**The copy** is rebuilt and uploaded (`copy_seq + 1`) by any owner device
that is unlocked and online:

- within **1 hour** after an item in scope changes (debounced, so a burst of
  edits gives one upload);
- at least every **7 days** while some owner device is unlocked, even with
  no change (so the grantee can see the owner was active recently);
- when the grant is created, its scope changes, or `include_keys` changes.

So after the owner dies or becomes unable to act, the copy holds every item
as of the owner's **last online, unlocked session** (normally at most an
hour behind it). Changes made later on a device that never came online
again, and changes made in the last hour before the end, may be missing.
TOTP seeds in the copy still give working codes; passwords changed by the
owner after the copy are stale. The grantee's app shows the copy's date
prominently.

**The package** is rebuilt (new `R`, new `copy_key`, new box,
`package_epoch + 1`, `PUT …/package`, then a new copy under the new key)
when:

- the grantee's identity changes (new card; voice check again);
- the owner's server, mailbox or CA changes (new grant on the new server;
  new invite);
- a revoke (5.6) says the vault key may be known.

A rebuild **keeps** the server-side state: a pending request keeps its
`requested` and `opens`, a released grant stays released (the grantee then
fetches the new package and copy). Owner devices check on unlock that
`package_epoch` and `copy_seq` agree with `GET …/emergency` and repair what
does not.

### 5.6 Interaction with revoke

If the vault key may be known (always for device revocation,
device-management.md 4.2), `copy_key` may be too: the package is rebuilt
with a new `copy_key` and `R` (5.5), and the old copy is replaced. The
attacker who had the vault key could already read every item, so this only
stops them reading **future** copies. No slot is involved, so nothing in
`Vault::revoke` changes.

## 6. Compatibility with older versions

- Nothing in the vault file changes: no slot, only the settings
  `emergency/*` and `emergency-for/*`, which older versions keep without
  reading.
- An owner device on an older version does not refresh the copy; the copy
  is then as old as the last refresh by a newer device. The grant list shows
  "copy last made by <device> on <date>".
- An older Worker (revision 2) answers 404 to `/emergency`; the app asks to
  run `vault cloud update`. `vault-server` (the native server repository)
  needs the same API before Docker or native users get the feature.

## 7. Threat model

| Actor | Attack | Protection | Residual risk |
| --- | --- | --- | --- |
| Grantee | Gets access without waiting | `R` is on the server only; the package alone is useless | Grantee who controls or bribes the server (below) |
| Grantee | Requests while the owner is fine | 30-day minimum wait; banner on every unlock and notifications on days 0, 7, 14, 21, 28, 29; Refuse; 24 h cooldown after a refusal; repeated requests are visible | Owner who does not open any device for 30 days |
| Grantee after release | Writes to the vault, takes over cloud sync, signs as the owner, re-shares collections | Receives no vault, item or collection key, no slot secret, no mailbox token, no admin key or API token, no identity seed: only a copy of items | None: read-only is cryptographic |
| Grantee after release | Reads items added after the copy | Not in the copy | — (intended) |
| Grantee after release | Uses SSH/OpenPGP keys in the copy | Owner's `include_keys` choice | Accepted when included |
| Server / Cloudflare account / Docker host (A7) | Reads the package or copy | Package needs `ss` (grantee's X-Wing secret) and `R`; copy needs `copy_key` from the package | None |
| A7 | Releases `R` early, hides the request from the owner, ignores a refusal | Not preventable while the server keeps time; the owner's devices compare state on unlock and alarm on any `released` they did not see as `pending` | Early access by grantee + server collusion. Stated in the set-up screen |
| A7 | Swaps the package or copy | Owner signatures, pinned owner identity | Denial only |
| A7 | Serves an older copy | `copy_seq` and `made` are signed; the grantee's app keeps the highest seen and shows the date | A grantee who never saw the newer one gets older data |
| A7 | Resets a pending request by replaying a create | Create is refused for an existing grant; rebuilds keep state | None |
| Thief of the grantee's device | Uses the invite | The invite and package are in the grantee's encrypted vault (A1 for them); release still needs the wait and the owner not refusing | As A1 for the grantee |
| Someone who sees the invite | Starts a request | Owner's banner; the request alone gives nothing (they would also need the grantee's identity secret) | Nuisance requests; the owner removes and re-invites |
| Removed grantee | Keeps access | Grant, `R`, package and copy deleted; a new grant has a new `copy_key` | The copy they already downloaded |
| A6 quantum | Harvests package, copy and TLS | X-Wing for `ss`; `R` and `copy_key` symmetric. Recording `R` (TLS) and both ciphertexts does not help without `ss` | None known |
| Owner coerced | Forced to "Allow now" | Not preventable | Accepted |

## 8. Quantum safety

- Package confidentiality: X-Wing (ML-KEM-768 + X25519) combined with a
  256-bit `R` via HKDF-SHA256; XChaCha20-Poly1305 with commitment.
- Copy confidentiality: 256-bit `copy_key`, XChaCha20-Poly1305 with
  commitment.
- Package and copy integrity: ML-DSA-65 + Ed25519, both required.
- Server authentication of tokens: random 256-bit bearer tokens over TLS.
  TLS may be classical (A6 cloud sync row): a quantum attacker who recorded
  TLS could learn the grantee token and `R`, which give nothing without `ss`.

## 9. Failure and recovery cases

| Case | Behaviour |
| --- | --- |
| Server gone (account closed, Worker deleted) | No release. Owner's devices warn when `GET /emergency` fails for 7 days. The grantee sees "server unreachable" |
| Owner changed servers | New grant on the new server; the grantee gets a new invite (the old one points at the old server) |
| Grantee lost their vault | Owner removes and re-adds them |
| Grantee's identity rotated | New card; package rebuilt (state kept) |
| Package or copy fails to open | Shown as "the emergency package from Asha could not be opened (wrong key or damaged)"; grantee contacts owner if possible |
| Copy larger than 4 MiB | Refused at build; the owner is told to narrow the scope or exclude keys |
| No owner device online for a long time | Copy as of the last refresh; its date is shown to the owner on the grant list and to the grantee |
| Owner refuses after release | Too late for what was downloaded; the app offers Remove |

## 10. Tests and test vectors

- Vectors: fixed RNG → `R`, `copy_key`, `xwing_ct`, `ss`, `K`, the sealed
  package bytes and signature (deterministic ML-DSA), a copy of two items,
  pinned as hex.
- Box opens only with both `ss` and `R`; each alone fails at the
  commitment.
- Signature: each half tampered, wrong context, swapped owner identity.
- **Copy contents**: built from a vault holding every setting kind
  (`cloud-sync` with admin key and API token, `sharing-identity`,
  `recovery-split/*`, `emergency/*`, `device/*`, `travel*`, `sends`), every
  reserved `Vault …` field, a sealed item, an SSH key and a trashed item:
  the plaintext contains none of the secret byte strings (search the bytes)
  except the SSH key when `include_keys`; a new `ItemData` field added in a
  test build does not appear (allow-list).
- Server (vitest, `server/sync/test/emergency.test.ts`): state machine
  (idle → pending → released/refused, cooldown), alarms with a fake clock,
  `wait` under 30 days refused, release still refused at 29 days 23 hours
  if the alarm fired early, release allowed after 30 days with no alarm
  (object evicted), one alarm re-armed across several pending grants and
  reminders, **package rebuild keeps `pending` and `opens`**, create refused
  for an existing grant, lower `package_epoch` or `copy_seq` refused, wait
  change does not move `opens`, grantee token refused on every mailbox route
  and device token refused on grantee routes, copy refused before release,
  4 MiB limit, delete removes copy and `R`.
- Integration (`vault-cloud` tests against `wrangler dev`): set up, request,
  refuse, request again after cooldown, allow, download and open the copy
  read-only; an item edit produces a new copy within the debounce.
- Revoke path of 5.6.
- Fuzz: `SealedPackage`, `EmergencyCopy`, invite and `EmergencyPackage`
  decoders.

## 11. Implementation plan

1. **Box, package and copy types** — `crates/vault-core/src/emergency.rs`
   (new), using `xbox.rs` (recovery-split slice 2); the copy builder with its
   allow-list; vectors and the contents test.
2. **Server API** — `server/sync/src/index.js` (`REVISION = 3`, new tables,
   routes, alarm, reminders), tests in `server/sync/test/emergency.test.ts`;
   the same API in the `vault-server` repository.
3. **Client API** — `crates/vault-cloud/src/lib.rs` (calls),
   `crates/vault-cloud/src/emergency.rs` (new flows), `vault-sync` status file.
4. **Owner side in vaultd** — `crates/vaultd/src/daemon.rs`
   (`EmergencyAdd/List/Refuse/Allow/Remove`, copy refresh with debounce,
   repair on unlock, revoke rule), `vault-ipc`.
5. **Grantee side** — `vaultd` read-only copy viewer (no vault opened),
   `EmergencyAccept/Request/Open`.
6. **CLI and desktop** — `crates/vault-cli/src/emergency.rs` (new),
   `crates/vault-gui/src/app/emergency.rs` (new), banner in the sidebar
   status box.
7. **Phones** — `crates/vault-mobile/src/cloud.rs`, banner, local
   reminders and refuse.
8. **Docs** — user guide chapter, threat-model rows to M.

## 12. Open questions

- Should the owner's devices also **email or text** the owner when a request
  starts? The project hosts nothing, so this would need the owner's own mail
  setup.
- Should the dead-man's-switch variant (option F) be offered later?
- Should `include_keys` default to off?

Decided (README.md): 30 days minimum and default, one person, read-only
(made cryptographic by the copy design above).
