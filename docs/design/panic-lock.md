# Panic lock

Status: **Designed**, not built. Index and shared building blocks: [README.md](README.md).

Lock every device at once and wipe the keys they hold in memory, from any
one device, even a locked one. For a laptop snatched while open, a phone
taken at a border, or a feeling that something is wrong.

## 1. User-visible behaviour

- **Local triggers** (lock this device now, no network needed):
  - `vault panic --local`; desktop app menu and tray *Panic lock*; a global
    hotkey (default Ctrl+Alt+Shift+L, configurable; on Wayland through the
    GlobalShortcuts portal where the compositor offers it); phone: app
    shortcut, Android Quick Settings tile, iOS App Intent / Shortcuts action
    and Lock Screen widget button.
- **All devices**: the same triggers without `--local` (the hotkey and tile
  default to *all devices*, configurable). The device locks itself first,
  then sends the signed command. A locked device can send it too (it uses
  the standby key, device-management.md 3.1), so a phone in a pocket can
  lock a stolen laptop.
- **Effect on each device that receives it**:
  - the vault and every open collection are locked; vault key, item keys,
    collection keys and the device key are zeroized;
  - the parked quick-unlock key is destroyed (format.md 4.6), on phones also
    the stored `parked_bytes` and its Keystore/Keychain key;
  - the clipboard is cleared if it holds something the vault put there;
    paired clients are told to drop cached data; the SSH agent refuses until
    unlock;
  - the next unlock needs the **full** factors of a cold unlock (password
    plus the hardware factor, no quick unlock, no Windows Hello / Touch ID
    shortcut), once;
  - the activity log records "panic lock from <device> at <time>".
- The sending device shows which devices confirmed (they write a receipt
  when they next sync, 3.3) and which have not been reached.
- `vault panic --status` lists commands and receipts.

## 2. What it cannot do (said in the app and the guide)

- Reach a device that is **offline**, powered off with its disk still
  holding a parked key on a phone (it acts on the next start before showing
  any data, if it can reach the server then), or whose network the thief
  has turned off.
- Undo what was already read, copied, filled or exported.
- Stop a device whose `vaultd` or operating system is compromised (A4): it
  can ignore the command.
- Act faster than delivery: cloud sync pushes in seconds (WebSocket); folder
  sync depends on the folder service (seconds to minutes); phones only when
  the app runs (iOS and Android stop background network for apps that are
  not open; there is no push service, since the project hosts nothing).
- Revoke a device. If the device is gone for good, use Revoke
  (device-management.md) afterwards.

## 3. Data formats

### 3.1 Signal (the generic carrier, README B4)

Signals are small signed messages that need to reach devices even while
they are locked. Panic lock is kind 1; travel restore (travel-mode.md) is
kind 2; device revocation notice (device-management.md) is kind 3.

```
off   size   field
0     8      magic "VSIGNAL\x01"
8     16     vault_id
24    8      issuer device_id (u64 LE)
32    8      counter (u64 LE), per (issuer, key, key_epoch, kind), strictly increasing
40    8      issued_at (u64 LE, Unix seconds, issuer's clock)
48    1      kind
49    1      key: 1 = standby key, 2 = device key
50    4      key_epoch (u32 LE): the issuer's registry key_epoch (device-management.md 3.3)
54    2      body_len (u16 LE), <= 4096
56    n      body
56+n  3373   hybrid signature (ML-DSA-65 || Ed25519) over bytes[0 .. 56+n],
             context "secret-vault/signal/v1"
```

Counters are separate for each `(issuer, key, key_epoch, kind)`, so one kind
can never use up another's, and a new key starts afresh. A receiver accepts
a counter only if `last < counter <= last + 1024` (for the first signal it
sees in a series, `1 <= counter <= 1024`). A stolen key therefore cannot
sign counter 2^64 − 1 to block its issuer's later signals: such a signal is
refused, and the worst a thief can do is advance the series by 1,024 per
accepted signal, while the real issuer, who also advances it, keeps working
(its next counter is above whatever it last sent, and if it falls behind it
rotates its standby key, which starts a new series).

Panic body (kind 1, 8 + 8·count bytes; device ids must be distinct):

```
0   1   scope: 1 = all devices, 2 = all except the issuer, 3 = listed devices
1   1   flags: bit 0 full unlock next time (always set by current clients),
               bit 1 clear clipboard, bit 2 stop paired clients' caches
2   2   reserved, zero
4   4   count of listed device ids (scope 3), <= 32
8   8·c device ids
```

Revocation notice body (kind 3, 80 bytes): revoked `device_id` (u64),
its `device_fp` (32), its `standby_fp` (32), `at` (u64). It is **advisory
only**: it asks receivers to sync now. No receiver changes whom it trusts
because of a signal; trust changes only through the synced registry and its
decisions (device-management.md 4.5), read while unlocked.

Kind 1 must be signed with the standby key (`key = 1`); kinds 2 and 3 with
the device key (`key = 2`). A verifier refuses any other pairing, so a
standby key, which sits on disk without the vault key, can only ever lock
things.

**A lock is always obeyed.** A panic from any device that is not
**settled-revoked** (device-management.md 4.5) is acted on, and nothing a
device receives while locked can take a device off that list.

### 3.2 Transport

- **Outgoing**: `vaultd` has no network access, so it writes the signal to
  `cloud/outbox/<issuer hex>-<kind>-<key_epoch>-<counter>.sig`; `vault-sync` posts it and
  deletes the file once the server answers 201. The desktop app and phones
  post directly when they issue.
- **Cloud sync**: new Worker routes (in each mailbox Durable Object; the
  owner's own mailbox only):
  - `POST /v1/m/<id>/signals` (device token): body is the signal, at most
    8 KiB; the server assigns a sequence number, keeps the newest 64 signals
    for 30 days, and pushes `{"signal": seq}` on the watch WebSocket.
  - `GET /v1/m/<id>/signals?after=SEQ` (device token): signals after `SEQ`.
  - `vault-sync` writes each to `cloud/signals/<seq>.sig` (atomic rename),
    keeps the last 64.
- **Folder sync**: the sending `vaultd` writes `<synced file>.signals/<issuer hex>-<kind>-<key_epoch>-<counter>.sig`
  next to the synced file; receivers scan that folder every 5 s (also while
  locked) and never delete files there (as with conflict copies).
- **Phones** (`vault-mobile`): fetch signals on every app start and
  foreground, **before** showing any data or using a parked key, with a
  2-second limit; then over the open WebSocket while running.

### 3.3 Receipts

After applying a panic signal, a device adds to its own registry entry's
`acks` (a new field in `device/<id>`, list of `(issuer, counter, applied_at)`,
newest 8) at its next unlock, so the sender can see who acted. Locked devices
also write a pending local log note (activity-log.md 3.4).

### 3.4 Verifier state (per device, in `vaultd`'s state directory)

```
standby-keys:  postcard(Vec<(device_id u64, key_epoch u32, standby_pub bytes,
                             previous: Option<(u32, standby_pub bytes)>, settled_revoked: bool)>)
               refreshed only on unlock, from the registry and its decisions; the previous
               standby key is kept so a device that just rotated can still lock others
               that have not synced
signal-seen:   postcard(Vec<((issuer u64, key u8, key_epoch u32, kind u8), highest counter u64)>)
```

Both are integrity-relevant but not secret. They live in `vaultd`'s private
state directory, which same-user programs cannot write (dedicated user,
threat-model.md A3). The issuing counter of this device is in `signal-seen`
too (its own id).

## 4. Keys and labels

| Use | Key | Label |
| --- | --- | --- |
| Panic signatures | standby key (device-management.md 3.1) | context `secret-vault/signal/v1` |
| Travel restore and revocation notice signatures | device key | same context; kind and key byte are inside the signed bytes |
| Standby key derivation | `HKDF(standby_seed, info = "vault/standby/v1/" || "mldsa" / "ed25519")` | `vault/standby/v1/` |

No encryption: a panic signal is not secret. It tells the server which
device panicked and when, which the server can see from traffic anyway.

## 5. Protocol

### 5.1 Issue

1. Lock this device first (zeroize, drop parked key) — before any network.
2. Read `standby-key`, `counter = signal-seen[(self, 1, key_epoch, 1)] + 1`,
   store it **before** signing (so a crash never reuses a counter).
3. Build and sign the signal; write it to every transport that is
   configured; retry in the background for 24 hours with backoff until the
   server acknowledges.
4. On a phone with no network: keep it queued, show "will send when online".

### 5.2 Receive (each device, locked or not)

1. Parse with the fixed layout; refuse wrong magic, `body_len` over 4096,
   trailing bytes.
2. `vault_id` must be this vault's.
3. Look up the issuer and `key_epoch` in `standby-keys` (current or
   previous key); refuse unknown issuers and **settled-revoked** issuers
   only. Revoked-unsettled and disputed issuers are accepted for kind 1.
4. Verify both signature halves with that standby key (kind 1); kinds 2 and
   3 are not verified while locked (step 8, 9). Refuse any other `key` value
   for the kind.
5. Replay and jump: accept only if `last < counter <= last + 1024` for the
   series `(issuer, key, key_epoch, kind)`; store the new counter **before**
   acting.
6. Scope: apply if this device is in scope.
7. Act (section 1). `issued_at` is shown, not trusted: a late signal still
   locks (locking is always safe), and a device that was fully unlocked
   after `issued_at` still locks once more.
8. Kind 2 (travel restore) needs this device's own device key to open its
   box, so it is handled only while unlocked; a locked device keeps it until
   unlock.
9. Kind 3 (revocation notice): never applied. A locked device notes it
   and tells `vault-sync` to fetch the vault now; at the next unlock the
   registry decides (device-management.md 4.5), after which the notice is
   verified with the issuer's device key for the activity log only.

### 5.3 Abuse limits

- At most one panic acted on per issuer per 10 seconds (a flood of valid
  signals cannot keep a device in a lock loop faster than the user can
  type); the counter still advances.
- A device that receives more than 20 panics in an hour shows "Panic locks
  keep arriving from <device>: revoke it?" — a stolen device whose standby
  key is being used for nuisance.

## 6. Compatibility with older versions

- Older versions do not read signals; they are not locked remotely. The
  sending device's status lists them as "older version, cannot be locked
  remotely".
- Signals are outside the vault file, so nothing in the file changes; the
  `acks` field is new in `device/<id>`, which older versions do not read.
- An older Worker answers 404 on `/signals`; the app asks for
  `vault cloud update`. `vault-server` needs the same routes.

## 7. Threat model

| Actor | Attack | Protection | Residual risk |
| --- | --- | --- | --- |
| Thief with an unlocked laptop | Keeps reading | Panic from the phone; laptop's `vault-sync` gets the push in seconds; `vaultd` locks | Thief who disconnects the network first, or copies data before the signal arrives |
| A7 server | Forges a panic | Signature by a registered standby key | None |
| A7 server | Replays an old panic | Per-issuer counter, stored before acting | None (one extra lock at most if state was lost, see 9) |
| A7 server | Drops or delays signals | Not preventable; folder sync is a second path where configured | Panic fails silently on cloud-only setups; the sender sees missing receipts |
| A1 thief of a powered-off device | Reads `standby-key` from disk | Can only sign panics (revocation notices need the device key, which needs the vault key); on hardware-sealed platforms the seed needs that hardware | Nuisance locks (rate-limited, and the user can revoke the device) |
| Revoked device | Sends panics | Ignored once the revocation is settled and synced | Nuisance locks before that (a lock is safe), rate-limited |
| Thief with an unlocked device D and the password | Sends kind-3 notices against every other device so that locked devices stop obeying their panics | Kind 3 is advisory and never changes trust; only settled decisions synced while unlocked do, and revoking needs a second factor (device-management.md 4.2, 4.5) | None for locked devices |
| Thief with a standby key | Signs counter 2^64 − 1 to block the issuer's future panics | Counter may advance at most 1,024 per signal; separate series per key, kind and key epoch; the issuer rotates its standby key if blocked | A few refused signals before rotation |
| A3 same-user malware | Writes fake signal files into `cloud/signals/` | Signals are verified; state files are in `vaultd`'s directory | Nuisance only if it has a valid signal to replay (counter prevents) |
| A4 root on a receiving device | Ignores the command | Out of scope (threat-model.md 7) | Accepted |
| Coercer | Forces the user to not send | Not preventable | Accepted |

## 8. Quantum safety

- Signals are signed with ML-DSA-65 + Ed25519, both required: a quantum
  attacker who breaks Ed25519 still cannot forge a panic.
- No confidentiality is claimed or needed.
- Transport TLS may be classical; only integrity matters, and it comes from
  the signature.

## 9. Failure and recovery cases

| Case | Behaviour |
| --- | --- |
| `signal-seen` lost (state wiped) | The device accepts the newest stored signal per issuer once more (at most one extra lock), then continues |
| Issuer's counter file lost | The issuer reads its own highest counter per series from the server's stored signals and its registry `acks`; if that is not possible it rotates its standby key (`key_epoch + 1`), which starts new series. Until other devices sync the new key they still accept the previous one |
| A thief advances a series with valid signals | Each accepted signal is a lock (rate-limited); the real issuer's next signal may then be refused as too far behind, so the issuer's app, seeing its signal not acknowledged, rotates its standby key |
| Clock wrong on issuer | Only display is affected |
| Lock loop from a compromised standby key | Rate limit, then revoke the issuing device |
| Server keeps only 64 signals | A device offline long enough to miss more than 64 signals loses none that matter: it applies the newest panic it sees |

## 10. Tests

- Vectors: a fixed standby seed, a panic signal (all bytes) and its
  signature; a travel restore with the device key; negative vectors for key
  byte swap and kind swap.
- Parser fuzz target `signal_parse` in `fuzz/`.
- Replay: same counter twice, lower counter, counter stored before act
  (crash injection between store and act).
- Jump limit: counter `last + 1025` and `2^64 − 1` refused; first signal of
  a series above 1,024 refused; series kept apart by key, kind and
  `key_epoch`; a new `key_epoch` accepted with the previous key cached.
- Trust while locked: kind-3 notices against every device leave
  `standby-keys` unchanged; panics from revoked-unsettled and disputed
  issuers obeyed; from settled-revoked issuers ignored.
- Locked receive: `vaultd` with quick unlock parked key receives a panic and
  the parked key is gone; the next unlock requires password + factor.
- Server tests (`server/sync/test/signals.test.ts`): 64-signal cap,
  30-day expiry, push on WebSocket, wrong token.
- End to end: two devices on `wrangler dev`, issue from the locked one,
  the other locks within 5 s.

## 11. Implementation plan

1. **Signal format** — `crates/vault-core/src/signal.rs` (new): encode, parse,
   sign, verify; fuzz target; vectors. Depends on device-management slice 1.
2. **vaultd receive and local lock** — `crates/vaultd/src/daemon.rs` (lock
   path that drops the parked key and sets "full unlock next"),
   `crates/vaultd/src/sync.rs` (signal folder scan, also while locked),
   `store.rs` (state files).
3. **Server** — `server/sync/src/index.js` signals routes and push; tests;
   `vault-server` repository.
4. **vault-sync** — `crates/vault-cloud/src/bin/vault-sync.rs` fetch and
   mirror signals; `crates/vault-cloud/src/lib.rs` POST.
5. **Triggers** — `vault panic` in `crates/vault-cli/src/main.rs`; desktop
   menu, tray and hotkey in `crates/vault-gui`; phone shortcut, tile and
   widget in `mobile/` and `crates/vault-mobile/src/lib.rs`.

## 12. Open questions

- Should there be a way to panic **without any device** (all devices lost
  or taken), for example a "panic passphrase" kept on the emergency sheet
  that derives a standby key? It is a second secret to keep, but would let
  a friend's computer send the lock.
- Should a panic also **stop cloud sync** on the receiving devices until the
  next full unlock (so a thief cannot watch for new versions)?

Decided (README.md): no panic phrase.
