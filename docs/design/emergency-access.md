# Emergency access

Status: **Designed**, not built. Index and shared building blocks: [README.md](README.md).

A trusted person (the **grantee**) can ask for access to the owner's vault.
If the owner does not refuse within a waiting period (30 days), the
grantee gets either the whole vault or chosen shared collections, read-only.
For the case where the owner has died, is in hospital, or cannot be reached.

## 1. User-visible behaviour

**Owner, setting up** (Settings → Emergency access → *Add a person*, or
`vault emergency add CARD --wait 7d --scope vault|collections ID...`):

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

**After the wait**: the grantee's app downloads the owner's vault (or the
collections) and opens it read-only as "Asha's vault (emergency access)".
They can view, copy, fill and export. They cannot change it, and their
access does not follow later changes beyond what the server still serves.
The owner's devices show "Ravi has had emergency access since 7 Jan".

**Removing a grantee** removes their slot and their record on the server,
and rotates the vault key (format.md 6.4) by default; untick only if they
never requested access.

## 2. Where the timer can be enforced: options

The server and the Cloudflare Worker are untrusted for confidentiality
(threat-model.md A7). The question is who decides that the wait is over.

| Option | How | Can the server read? | Can the server release early? | Works if the owner is gone? | Verdict |
| --- | --- | --- | --- | --- | --- |
| A. Server holds everything wrapped to the grantee, releases after the delay | Package sealed to grantee's X-Wing key, server hands it over at the deadline | No | Yes, and the grantee could also take it before asking if it were given to them | Yes | Acceptable, but a leaked package is final |
| **B. Split release (recommended)** | The package is sealed under `HKDF(X-Wing secret for the grantee ‖ R)`. The server keeps `R` and releases it at the deadline | No: it lacks the grantee's X-Wing secret | Yes (the server decides time) | Yes | Recommended |
| C. Owner's devices pre-wrap and release | A grantee's request goes to the owner's devices; an owner device releases after the delay | No | No | **No**: a locked, lost or destroyed device never releases. Defeats the purpose | Rejected |
| D. Time-lock puzzle (RSW repeated squaring) | Package locked by a puzzle that takes ~7 days of sequential work | No | n/a | Yes | Rejected: RSA-group puzzles fall to a quantum computer; the work cannot be cancelled by refusal; timing varies 10× with hardware |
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

## 3. Data formats

### 3.1 Grant record in the owner's vault

Setting `emergency/<32 hex grant_id>` (format.md 5.2):

```rust
struct EmergencyGrant {
    version: u8,                   // 1
    grant_id: [u8; 16],            // random
    grantee: Vec<u8>,              // grantee's encoded PublicIdentity (3200)
    grantee_name: String,          // <= 64
    scope: Scope,                  // Vault | Collections(Vec<[u8; 16]>)  (<= 16 ids)
    wait_secs: u32,                // 2 592 000 (30 days) ..= 7 776 000 (90 days)
    slot_id: Option<[u8; 16]>,     // Vault scope: the emergency Recovery slot
    secret: Option<[u8; 32]>,      // Vault scope: that slot's secret (see 4.6)
    issued: u64,                   // time of the package now on the server
    package_epoch: u64,            // +1 every time the package is rebuilt
    created: u64,
}
```

About 3.5 KB, within the 16 KiB setting limit.

### 3.2 Package (plaintext, inside the box)

```rust
struct EmergencyPackage {
    version: u8,                   // 1
    grant_id: [u8; 16],
    owner_fp: [u8; 32],
    grantee_fp: [u8; 32],
    issued: u64,
    package_epoch: u64,
    vaults: Vec<PackageVault>,     // 1 (Vault scope) or 1..=16 (Collections)
}
struct PackageVault {
    vault_id: [u8; 16],
    kind: u8,                      // 1 = owner's vault, 2 = shared collection
    secret: [u8; 32],              // kind 1: the emergency Recovery slot secret
                                   // kind 2: the collection's current vault key
    key_fp: [u8; 32],              // kind 2: key fingerprint (format.md 5.3); zero for kind 1
    server: String,                // https URL
    mailbox: String,               // 32 hex
    read_token: String,            // read-only token for that mailbox (3.4)
    ca_cert: Option<String>,       // as CloudSettings, for a server with its own CA
}
```

Kind 1 gives the secret of a slot, not the vault key, so removing the slot
cuts the grantee off from every later copy without touching anything else.
Kind 2 must give the key itself, because collection files only take member
slots (format.md 3.2), and the grantee is not a member.

### 3.3 Sealed package (what the server stores)

```
SealedPackage = postcard({
    version: u8,                   // 1
    grant_id: [u8; 16],
    package_epoch: u64,
    owner: Vec<u8>,                // owner's encoded PublicIdentity
    xwing_ct: [u8; 1120],          // X-Wing.Encapsulate(grantee's kem key)
    nonce: [u8; 24],
    commit: [u8; 32],
    ciphertext: Vec<u8>,           // AEAD of postcard(EmergencyPackage), padded to 4 KiB multiple
    sig: Vec<u8>,                  // owner's hybrid signature, 3373 bytes
})
```

`sig` covers `postcard` of every field before it, context
`secret-vault/emergency/v1`.

### 3.4 Server state (one table in the owner's mailbox Durable Object)

```
emergency(grant TEXT PRIMARY KEY,        -- 32 hex
          grantee_token TEXT NOT NULL,   -- SHA-256 hex of the grantee's 256-bit token
          wait INTEGER NOT NULL,         -- seconds
          release_secret BLOB NOT NULL,  -- R, 32 bytes
          package BLOB NOT NULL,         -- SealedPackage, <= 64 KiB
          state TEXT NOT NULL,           -- idle | pending | refused | released
          requested INTEGER, opens INTEGER, refused INTEGER, released INTEGER,
          events TEXT NOT NULL)          -- JSON list of the last 32 state changes
readers(token TEXT PRIMARY KEY, grant TEXT, created INTEGER)   -- read-only tokens (hash)
```

API (all `Cache-Control: no-store`):

| Call | Who | Does |
| --- | --- | --- |
| `PUT /v1/m/<id>/emergency/<grant>` | owner device token | Create or replace: `{grantee_token_hash, wait, release_secret, package}`; state reset to `idle` unless `released` |
| `GET /v1/m/<id>/emergency` | owner device token | List grants with state and times (no secrets) |
| `POST /v1/m/<id>/emergency/<grant>/refuse` | owner device token | `pending` → `refused` |
| `POST /v1/m/<id>/emergency/<grant>/allow` | owner device token | `pending` → `released` now |
| `DELETE /v1/m/<id>/emergency/<grant>` | owner device token | Delete the grant and its read tokens |
| `GET /v1/m/<id>/emergency/<grant>/package` | grantee token | The sealed package (useless without `R`) |
| `POST /v1/m/<id>/emergency/<grant>/request` | grantee token | `idle`/`refused` → `pending`, `opens = now + wait`; a refusal blocks new requests for 24 h |
| `GET /v1/m/<id>/emergency/<grant>/release` | grantee token | `R` once `state = released` or `now >= opens` (then sets `released`); 403 with `opens` otherwise |
| `GET /v1/m/<id>` with a read token | grantee | The vault file, as a device would, read only; PUT and every other call refused |

The server refuses a `PUT` with `wait` under 2 592 000 seconds (30 days) or
over 7 776 000; the owner's app never sends one, and the grantee's app shows
the signed `wait` from the invite and warns if `opens - requested` reported
by the server is shorter.

**Timer storage over 30 days.** A request's deadline lives in the
`emergency` row (`requested`, `opens`), in the Durable Object's SQLite
storage, so it survives evictions, Worker updates and restarts; nothing
depends on the object staying in memory for 30 days. A Durable Object has
**one** alarm, so it is set to the earliest `opens` of all pending grants
(and the next reminder time, below) and re-armed after each firing. The
alarm is only a convenience: `release` compares `now` with the stored
`opens` itself, so a missed or late alarm cannot release early or hold
access back. Docker (workerd) keeps alarms in the same storage **(verify
across container restarts)**; `vault-server` stores the deadline in its
database and re-checks pending grants at start-up and every minute.
Storage cost is a few hundred bytes per grant.

**Reminders during the 30 days.** The project has no push service, so the
server cannot notify a device that is not connected. Instead:

- the watch WebSocket sends the pending state at connect and at each
  reminder time; `vault-sync` writes `cloud/emergency.status`;
- `vaultd` shows the red banner on **every** unlock while a request is
  pending, and the desktop app raises a system notification at request time
  and again on days 7, 14, 21, 28 and 29 (as soon as it next runs after each
  of those times), with the days left;
- phone apps show the banner and a local notification when they are next
  opened, and schedule local notifications for the same days (local
  notifications need no server);
- `vault status` prints it;
- if no owner device has fetched the pending state within 7 days of the
  request, the next device that does shows it as urgent ("pending for 9
  days, opens in 21 days").

A long wait trades speed of access in a real emergency for many chances to
see and refuse an unwanted request. The watch WebSocket sends
`{"emergency": {"grant": "...", "state": "pending", "opens": n}}` to owner
devices. `vault-sync` writes the list to `cloud/emergency.status`, and
`vaultd` reads it like `helper.status`.

Read tokens are created by the owner's device with the grant (one per
mailbox in the package) and are active at once: they only give ciphertext,
and the grantee does not have them until the package is open.

## 4. Keys and protocol

### 4.1 Derivations

```
(xwing_ct, ss) = X-Wing.Encapsulate(grantee.kem)
R              = getrandom(32)
K              = HKDF(ikm  = ss || R,
                      salt = grant_id,
                      info = "vault/emergency-key/v1" || owner_fp || grantee_fp || u64(package_epoch))
ciphertext     = AEAD under K with the commitment rule (format.md 4.4),
                 aad = "vault/emergency-aad/v1" || grant_id || u64(issued) || u64(package_epoch)
grantee_token  = getrandom(32), base64url; server stores SHA-256
read_token     = getrandom(32), base64url; server stores SHA-256
emergency slot = Recovery slot, KEK = HKDF(E, salt, "vault/kek-recovery/v1" || slot id)   (unchanged)
```

Labels: `vault/emergency-key/v1`, `vault/emergency-aad/v1`, signature
contexts `secret-vault/emergency/v1` and `secret-vault/emergency-invite/v1`.

### 4.2 Set up (owner)

1. Fresh factor proof. Check the grantee's card and the voice check of
   safety codes.
2. Vault scope: `E <- getrandom(32)`; add a `Recovery` slot for `E`
   (format.md 6.2), label "Emergency access: Ravi".
3. Create one read token per mailbox in scope (own mailbox, or each
   collection's mailbox, which the owner administers).
4. Build the package, seal (4.1), sign.
5. `PUT` the grant with `grantee_token` hash, `wait`, `R`, the sealed package.
6. Store `EmergencyGrant` (with `E`) in the vault; zeroize `R`, `ss`, `K`.
7. Give the grantee an **invite**: `sveinv1.` + base64url of
   `postcard({ server, mailbox, grant_id, grantee_token, ca_cert, owner: PublicIdentity, owner_name, wait, sig })`,
   `sig` by the owner with context `secret-vault/emergency-invite/v1`.
   It is a bearer secret for the request API only; send it by any private
   channel. The grantee's app verifies the signature, checks the owner's
   safety code against the one exchanged, and stores the invite in the
   setting `emergency-for/<grant hex>` in the grantee's vault.

### 4.3 Request and release (grantee)

1. *Request access*: `POST …/request`. The app shows the opening date.
2. At or after `opens`: `GET …/package` and `GET …/release` (one call each).
3. Verify `sig` with the stored owner identity; `grant_id` and
   `package_epoch` match the response; open the box with the grantee's
   identity and `R`.
4. For each vault: download with `read_token`; kind 1: unlock the
   emergency slot with `secret`; kind 2: open with the key, check the key
   fingerprint and the signed member list (format.md 5.3) against the pinned
   owner. Open read-only.
5. Keep the package in the grantee's vault (`emergency-for/<grant hex>`) so
   that later downloads work while the read token lives.

### 4.4 Refuse, allow, remove (owner)

- Refuse: any owner device, unlocked, `POST …/refuse`. Logged locally
  (activity-log.md).
- Allow now: `POST …/allow`.
- Remove: `DELETE` the grant; remove the emergency slot (format.md 6.3);
  delete read tokens; rotate the vault key (6.4) by default. For collection
  scope, removing a grantee who has been released also means rotating each
  collection's key (as when removing a member).

### 4.5 Keeping the package current

The package must be rebuilt (new `R`, new box, `package_epoch + 1`, `PUT`)
when:

- a collection in scope changes key (member removed; the owner's device does
  it in the same step);
- the emergency slot is re-made (4.6);
- the owner's server, mailbox or CA changes;
- the grantee's identity changes (they send a new card; voice check again).

Owner devices check on unlock that `issued` and `package_epoch` agree with
`GET …/emergency` and rebuild if not. Rebuilding never weakens a pending
request: the state is kept, unless the owner refused.

### 4.6 Interaction with revoke

As for split recovery (recovery-split.md 4.5): if the vault key may be
known, `E` may be too, so a new `E`, a new slot and a new package are made
automatically and the old slot is dropped; otherwise `vaultd` passes `E` as
the slot's credential and the slot is re-wrapped with the same secret. The
package does not change in the second case.

## 5. Compatibility with older versions

- The emergency slot is an ordinary `Recovery` slot.
- `emergency/*` and `emergency-for/*` are settings that older versions keep
  without reading.
- An older version's revoke drops the slot. The next new version to unlock
  sees an `EmergencyGrant` with no slot and rebuilds slot and package (new
  `E`), telling the owner.
- An older Worker (revision 2) answers 404 to `/emergency`; the app asks to
  run `vault cloud update`. `vault-server` (the native server repository)
  needs the same API before Docker or native users get the feature.

## 6. Threat model

| Actor | Attack | Protection | Residual risk |
| --- | --- | --- | --- |
| Grantee | Gets access without waiting | `R` is on the server only; the package alone is useless | Grantee who controls or bribes the server (below) |
| Grantee | Requests while the owner is fine | 30-day minimum wait; banner on every unlock and notifications on days 0, 7, 14, 21, 28, 29; Refuse; 24 h cooldown after a refusal; repeated requests are visible | Owner who does not open any device for 30 days |
| Server / Cloudflare account / Docker host (A7) | Reads the vault or package | Package needs `ss` (grantee's X-Wing secret) and `R`; vault needs `E` | None |
| A7 | Releases `R` early, hides the request from the owner, ignores a refusal | Not preventable while the server keeps time; the owner's devices compare state on unlock and alarm on any `released` they did not see as `pending` | Early access by grantee + server collusion. Stated in the set-up screen |
| A7 | Swaps the package | Owner signature, pinned owner identity | Denial only |
| A7 | Replays an older package | `package_epoch` and `issued` in the signed data; the grantee's app keeps the highest epoch seen; an old package's slot secret no longer opens a file whose slot was re-made | Old package with a still-valid slot (epoch rolled back before any newer one was seen) gives what the grantee would get anyway |
| Thief of the grantee's device | Uses the invite | The invite and package are in the grantee's encrypted vault (A1 for them); release still needs the wait and the owner not refusing | As A1 for the grantee |
| Someone who sees the invite | Starts a request | Owner's banner; the request alone gives nothing (they would also need the grantee's identity secret) | Nuisance requests; the owner removes and re-invites |
| Removed grantee | Keeps access | Slot removed, read token deleted, vault key rotated | Data they already downloaded |
| A6 quantum | Harvests package and TLS | X-Wing for `ss`; `R` symmetric. Recording `R` (TLS) and the package does not help without `ss` | None known |
| Owner coerced | Forced to "Allow now" | Not preventable | Accepted |

## 7. Quantum safety

- Package confidentiality: X-Wing (ML-KEM-768 + X25519) combined with a
  256-bit `R` via HKDF-SHA256; XChaCha20-Poly1305 with commitment.
- Package integrity: ML-DSA-65 + Ed25519, both required.
- Server authentication of tokens: random 256-bit bearer tokens over TLS.
  TLS may be classical (A6 cloud sync row): a quantum attacker who recorded
  TLS could learn tokens and `R`, which give nothing without `ss`.
- The vault itself: symmetric, as today.

## 8. Failure and recovery cases

| Case | Behaviour |
| --- | --- |
| Server gone (account closed, Worker deleted) | No release. Owner's devices warn when `GET /emergency` fails for 7 days. The grantee sees "server unreachable" |
| Owner changed servers | 4.5 rebuild on the new server; the grantee gets a new invite (the old one points at the old server) |
| Grantee lost their vault | Owner removes and re-adds them |
| Grantee's identity rotated | New card; package rebuilt |
| Package fails to open | Shown as "the emergency package from Asha could not be opened (wrong key or damaged)"; grantee contacts owner if possible |
| Emergency slot dropped by an older version | Section 5 |
| Owner refuses after release | Too late for what was downloaded; the app offers Remove (rotates keys) |

## 9. Tests and test vectors

- Vectors: fixed RNG → `E`, `R`, `xwing_ct`, `ss`, `K`, the sealed package
  bytes and signature (deterministic ML-DSA), pinned as hex.
- Box opens only with both `ss` and `R`; each alone fails at the
  commitment.
- Signature: each half tampered, wrong context, swapped owner identity.
- Server (vitest, `server/sync/test/emergency.test.ts`): state machine
  (idle → pending → released/refused, cooldown), alarms with a fake clock,
  `wait` under 30 days refused, release still refused at 29 days 23 hours
  if the alarm fired early, release allowed after 30 days with no alarm
  (object evicted), one alarm re-armed across several pending grants,
  tokens of the wrong kind (device token on grantee routes and the reverse),
  read token refused on PUT, 64 KiB limit, delete removes read tokens.
- Integration (`vault-cloud` tests against `wrangler dev`): set up, request,
  refuse, request again after cooldown, allow, download and open read-only.
- Revoke paths of 4.6 and the older-version path of section 5.
- Fuzz: `SealedPackage`, invite and `EmergencyPackage` decoders.

## 10. Implementation plan

1. **Box and package types** — `crates/vault-core/src/emergency.rs` (new),
   using `xbox.rs` (recovery-split slice 2); vectors.
2. **Server API** — `server/sync/src/index.js` (`REVISION = 3`, new table,
   routes, alarm), tests in `server/sync/test/emergency.test.ts`; the same API
   in the `vault-server` repository.
3. **Client API** — `crates/vault-cloud/src/lib.rs` (calls),
   `crates/vault-cloud/src/emergency.rs` (new flows), `vault-sync` status file.
4. **Owner side in vaultd** — `crates/vaultd/src/daemon.rs`
   (`EmergencyAdd/List/Refuse/Allow/Remove`, rebuild on unlock, revoke rule),
   `vault-ipc`.
5. **Grantee side** — `vaultd` read-only extra vault (reusing
   `crates/vaultd/src/shared.rs` opening logic with writes refused),
   `EmergencyAccept/Request/Open`.
6. **CLI and desktop** — `crates/vault-cli/src/emergency.rs` (new),
   `crates/vault-gui/src/app/emergency.rs` (new), banner in the sidebar
   status box.
7. **Phones** — `crates/vault-mobile/src/cloud.rs`, banner and refuse.
8. **Docs** — user guide chapter, threat-model rows to M.

## 11. Open questions

- Should the owner's devices also **email or text** the owner when a request
  starts? The project hosts nothing, so this would need the owner's own mail
  setup.
- Should the dead-man's-switch variant (option F) be offered later?

Decided (README.md): 30 days minimum and default, one person, read-only.
