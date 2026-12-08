# Security designs for new features

Status: **Designed, not built** (2026-12-08). Docs only: no code in this
change. Each design follows the rules of [brief.md](../brief.md) section 11
and [format.md](../format.md), and adds rows to
[threat-model.md](../threat-model.md) marked *Designed*.

## Questions for the owner

These need a decision from you; the designs work either way, and the
default each one assumes is in brackets.

1. **Lost device and family sharing.** When you revoke a lost device, should
   your sharing key also be replaced? It is safer, but every family member
   then has to re-check your safety code by phone. [Yes, always.]
2. **Emergency access waiting time.** Is 7 days right? Should whole-vault
   access need **two** emergency contacts to agree? Is read-only enough, or
   should a contact be able to take over (for example to keep family sharing
   running)? [7 days, one person, read-only.]
3. **Who keeps the emergency clock.** The waiting period is kept by your own
   sync server. Someone who controls your Cloudflare account (or Docker
   computer) *and* is your emergency contact could skip the wait, though
   neither alone can read anything. Is that acceptable? [Yes; no safer option
   works when you cannot respond.]
4. **Travel mode paper code.** Travel collections need their own paper
   recovery code (kept with your emergency sheet) in case every device is
   lost. Acceptable, or should they only be recoverable from another device?
   [Paper code.]
5. **Family collections and travel.** Family shared collections cannot be
   truly hidden by travel mode. Leave them out of travel mode entirely, or
   allow hiding them from view with a clear "not protected" label? [Leave
   out.]
6. **Breach list size.** The offline breach list is about 2.3 GB for exact
   answers or 1.1 GB for "likely breached" answers. Which on computers?
   [2.3 GB on computers, 1.1 GB on phones, both optional.] Should the
   project publish the list on GitHub, or should each person build it from
   their own download? [Publish.]
7. **Online breach check.** The current `vault health --online` sends five
   characters of each password's hash to a web service. Your rule says the
   vault must never do this, so the design removes it. Confirm. [Remove.]
8. **Secure send passphrase.** Require a spoken passphrase for every link,
   or only for passwords? [Passwords only.] Allow files up to 1 MB?
9. **Emergency sheet.** Include a QR code of the recovery code (easier to
   type in, but also easier to photograph)? Allow "Save as PDF" at all?
   [QR yes; PDF only after a warning.]
10. **Panic without devices.** If every device is lost or taken, should a
    second paper "panic phrase" let you lock everything from a friend's
    computer? [No.]
11. **Activity history.** Record which websites were filled, by default?
    Keep 90 days? [Yes, 90 days.]
12. **Sealed items.** May the recovery code also open items sealed with a
    security key, so losing all keys does not lose them? [No; two keys are
    required instead.]
13. **Split recovery.** Should paper shares carry their own passphrase?
    Should a holder's app wait a day before releasing a share? [No, no.]
    Is 2 of 3 the right default?
14. **Release checks.** Hold each release until an outside volunteer has
    rebuilt it and got the same files, or are two independent builds by the
    project enough? [Two builds.]

## Index

| Feature | Design | Key decision | Depends on |
| --- | --- | --- | --- |
| Split recovery | [recovery-split.md](recovery-split.md) | Shamir k-of-n over GF(256) of a **dedicated** recovery secret kept as an ordinary `Recovery` slot (older versions can use the rebuilt code); shares sealed to holders with X-Wing; returns go to a one-time X-Wing key of the recovering device after a spoken safety-code check | B1 |
| Emergency access | [emergency-access.md](emergency-access.md) | **Split release**: package sealed under HKDF(X-Wing secret for the grantee ‖ release secret R); the owner's server keeps R and releases it after the wait unless refused. Server can release early, cannot read | B1, B4-style server routes |
| Emergency sheet | [emergency-sheet.md](emergency-sheet.md) | Each sheet makes a **new** recovery code (the old one is not stored); PDF built in memory and handed to the print API without our own temp files; spooler caveats shown | — |
| Travel mode | [travel-mode.md](travel-mode.md) | Hidden data lives in **travel collections wrapped to device keys**, not to the person's sharing identity (which every device holds); hiding removes the device's slot, rotates the key and the device's own key | B1, B3, B4 |
| Per-item re-auth | [item-reauth.md](item-reauth.md) | Two levels: **Ask again** (policy, any factor, default) and **Seal with a security key** (FIDO2 hmac-secret, two keys required); Touch ID/Hello stay policy only | B5 |
| Panic lock | [panic-lock.md](panic-lock.md) | Signed **signal** (ML-DSA-65 + Ed25519) with the device's **standby key**, which works while locked and can only lock; per-issuer counter against replay | B3, B4 |
| Activity log | [activity-log.md](activity-log.md) | Per-device hash-chained segments, signed with the device key, stored as hidden **system records** in the vault, written only with other writes | B3, B5 |
| Device management | [device-management.md](device-management.md) | Synced signed registry; **Revoke device** removes server access, rotates vault, collection and identity keys, re-makes split and emergency secrets | B3 |
| Secure send | [secure-send.md](secure-send.md) | Key in the `#fragment`; a view is used only by a POST carrying a proof derived from the key (and passphrase), never by GET; strict CSP + SRI page served by the owner's Worker | — |
| Vault health | [vault-health.md](vault-health.md) | Remove `--online`; offline **binary fuse filter** of HIBP Pwned Passwords, signed with the release key; 2FA list from 2fa.directory built in; `.well-known/change-password` opened, never probed | release signing |
| Reproducible builds | [reproducible-builds.md](reproducible-builds.md) | Pinned toolchain and container by digest, `SOURCE_DATE_EPOCH`, path remapping, deterministic tar/deb; verify script rebuilds and checks against the PQ-signed `SHA256SUMS` | release signing |

## Ground rules used by every design

- **Post-quantum everywhere public keys appear**: key transport with X-Wing
  (ML-KEM-768 + X25519, `vault-core::xwing`), signatures ML-DSA-65 +
  Ed25519 with both halves required (`vault-core::identity`). Symmetric parts
  use XChaCha20-Poly1305 with the key-commitment rule of format.md 4.4,
  HKDF-SHA256, HMAC-SHA256, SHA-256 and Argon2id, all with 256-bit keys.
- **No new crypto crates.** Everything uses the crates `vault-core` already
  pins. The secure-send page compiles those same crates to WASM.
- **Every derivation has its own label** (list below), added to format.md
  section 8 by the slice that implements it.
- **Older versions keep working** (B5).

## Shared building blocks

### B1. X-Wing box

A sealed message to one X-Wing public key, used by split recovery, travel
restore and (with an extra input) emergency access:

```
seal(pk, label, bind, aad, pt):
  (ct, ss) = X-Wing.Encapsulate(pk)                     ct: 1120 bytes
  K        = HKDF(ikm = ss [|| extra], salt = SHA-256(ct), info = label || bind)
  nonce    = getrandom(24)
  commit   = HMAC-SHA256(K_commit(K), nonce)           format.md 4.4
  c        = XChaCha20-Poly1305(K_enc(K), nonce, pt, aad = label || aad)
  output   = ct || nonce || commit || u32 LE len(c) || c
open: recompute K with the X-Wing secret, check commit in constant time, then AEAD.
```

`bind` always names the recipient's fingerprint and the context's ids, so a
box cannot be replayed to a different recipient or purpose. Code:
`crates/vault-core/src/xbox.rs` (new).

### B2. Hybrid signatures

Unchanged from sharing.md: `ML-DSA-65 (3309) || Ed25519 (64)` over
`"vault/signed/v1" || u16 LE len(context) || context || message`, both
halves required. Every new use has its own context string.

### B3. Device keys

Defined in [device-management.md](device-management.md) section 3.1: each
device has a **device key** (X-Wing + hybrid signing; only while unlocked;
sealed under the vault key and, where present, the platform's hardware
keystore) and a **standby key** (hybrid signing only; usable while locked;
may only sign panic signals and locked-time log notes). Both
reuse the `Identity` derivation with new prefixes.

### B4. Signals

Defined in [panic-lock.md](panic-lock.md) section 3.1: small signed
messages carried through the owner's server (`/v1/m/<id>/signals`, pushed
over the watch WebSocket) or the sync folder, readable while locked. Kinds:
panic (1), travel restore (2), revocation notice (3).

### B5. Compatibility with older versions

- `format_version` stays 1. No header change.
- Vault-wide records are **settings** (format.md 5.2): merged by name, kept
  unread by older versions, at most 16 KiB each.
- Bulk records (activity log segments) use a new **item schema byte
  `0x04`** ("system record"). Older versions cannot decode them, so
  `vaultd` skips them in listings (`summaries`: `let Ok(it) = self.item(&id) else { continue }`)
  while merges, writes and revokes copy or re-key the records at the byte
  level. This is confirmed by test, not assumed (below).
- Per-item marks use **hidden custom fields** named `Vault …` (as trash and
  password history do). Older versions show these fields; the designs say
  what that means each time. New versions add every name they use to
  `ItemData::is_reserved_field`.
- New Worker routes raise `REVISION` (today 2); clients check it and ask for
  `vault cloud update`. The native `vault-server` repository must implement
  the same routes before Docker and native users get the feature.
- **Older-binary test** (first foundation slice): a CI job downloads the
  previous release's Linux build (verified by its checksum and signature)
  and runs a scripted round trip on a vault that holds every new record type:
  open, list, edit, sync-merge, revoke, write; then the new version checks
  every new record is still there and verifies.

## New domain-separation labels

```
recovery-split   vault/share-check/v1  vault/share-wrap/v1  vault/share-return/v1
                 vault/recovery-request-fp/v1
                 contexts: secret-vault/share/v1  secret-vault/share-return/v1
emergency        vault/emergency-key/v1  vault/emergency-aad/v1
                 contexts: secret-vault/emergency/v1  secret-vault/emergency-invite/v1
device keys      vault/device/v1/ (prefix)  vault/standby/v1/ (prefix)
                 vault/device-fp/v1  vault/standby-fp/v1
                 vault/device-seed-wrap/v1  vault/standby-seal/v1
                 contexts: secret-vault/device/v1  secret-vault/device-revoke/v1
                           secret-vault/identity-succession/v1
signals          context: secret-vault/signal/v1
activity log     vault/log-entry/v1  vault/log-genesis/v1  vault/log-segment-id/v1
                 contexts: secret-vault/log/v1  secret-vault/log-pending/v1
travel           vault/travel-recovery/v1/kem  vault/travel-recovery-fp/v1
                 vault/travel-restore/v1
                 contexts: secret-vault/travel-collection/v1  secret-vault/travel/v1
item seal        vault/item-seal-kek/v1  vault/item-seal-key/v1  vault/item-seal-aad/v1
secure send      vault/send-key/v1  vault/send-open/v1
breach filter    context: secret-vault/breach-filter/v1
```

Existing labels reused unchanged: `vault/kek-recovery/v1` (split, emergency,
sheet slots), `vault/kek-recipient/v1` (travel device slots),
`vault/enc/v1` and `vault/commit/v1` (every AEAD), `vault/recovery-check/v1`.

## Recommended order of implementation

Each step is one or more PR-sized slices from the designs; each slice keeps
the tree releasable.

1. **Foundations**: B1 X-Wing box and public sign/verify wrappers
   (recovery-split slice 2); item schema `0x04` with the older-binary test
   (activity-log slice 1); device keys and registry (device-management slices
   1 to 3).
2. **Privacy fix**: drop `vault health --online` and move the analysis into
   `vaultd` (vault-health slice 1). Small, and it brings the shipped code in
   line with the rule.
3. **Reproducible builds** slices 1 to 3 (independent; the verify script
   after release signing merges).
4. **Panic lock** (signals, local lock, server routes, vault-sync, triggers).
5. **Activity log** (core, vaultd, viewer).
6. **Revoke device** (device-management slices 4 to 6).
7. **Item re-auth**: Ask again first, then sealing.
8. **Emergency sheet** (renderer, slot lifecycle, print paths).
9. **Split recovery** (Shamir core, records, holder side, recovery flow,
   printed shares).
10. **Emergency access** (needs the Worker revision with its routes).
11. **Travel mode** (needs device keys, signals, revoke).
12. **Secure send** (Worker `Send` object, WASM page).
13. **Health**: breach filter, release job, 2FA list, pages.

Server-side slices of 4, 10 and 12 each raise `REVISION`; if they land in
one release, they share one revision bump and one `vault cloud update`.

## Adversarial review: what was found and fixed

The designs were reviewed as a hostile reviewer would, after the first
draft. Findings and what changed:

| # | Finding | Fix |
| --- | --- | --- |
| 1 | Travel mode: `vaultd` snapshots, conflict copies and sync-service history keep **older copies of the own vault** that still hold items from before they were moved into a travel collection, and they open with the same password | Snapshots older than a move are purged on every device; hiding checks D holds none; the residual risk (sync history, backups) is stated, with the advice to create such items in travel collections or change their passwords (travel-mode.md 5.1) |
| 2 | Travel collections needed a recovery slot, but a plain `Recovery` slot cannot be added to a new collection without the secret, and the secret must not be on the device | Recovery slot is `RecipientHybrid` to an X-Wing key derived from the paper code; only the public key is stored, so any device can add it (travel-mode.md 3.4) |
| 3 | Split-recovery and emergency secrets are kept in the vault body so benign revokes keep them; a **revoked device** read the body | Device revocation always re-makes them; factor revokes ask, defaulting to "may be known" (recovery-split.md 4.5, device-management.md 4.2) |
| 4 | Activity log: writing the vault on every item read would upload the whole file each time, burn the server's write budget and tell the server **when** items are read | Log entries ride on the next content write, lock, or a 6-hour timer; a local signed mirror covers crashes (activity-log.md 3.2, 5) |
| 5 | Activity log entries for travel-collection items would leave a usage list on a device in travel mode | Such entries carry no item or collection id |
| 6 | Breach filter: `vaultd` runs under `mlockall`, so memory-mapping a 2 GB filter would try to lock it into RAM; and `vaultd` has no network or client-writable directory | Lookups use `pread`; the client streams the verified file to `vaultd` in chunks (vault-health.md 5) |
| 7 | Full breach filter (2.25 GB) exceeds GitHub's 2 GiB release-asset limit | Published in two parts; signature covers the joined file |
| 8 | Sealed items: someone with the vault key could move a sealed envelope onto an item with their own website, to get the real password filled there | `item_id`, kind and URLs are bound inside the envelope and checked on unseal (item-reauth.md 5.2) |
| 9 | Older versions show `Vault reauth` and do not enforce it; their editors can delete it | Stated plainly; sealing (not policy) is the answer for items that must survive a downgrade (item-reauth.md 6) |
| 10 | Panic: `vaultd` has no network, so it cannot post a signal itself | Outbox folder read by `vault-sync` (panic-lock.md 3.2) |
| 11 | Panic: a stolen standby key could keep devices in a lock loop | Rate limit per issuer and a "revoke this device" prompt (panic-lock.md 5.3) |
| 12 | Split recovery: a zero `set_id` request does not say whose vault it is | The holder picks the owner from their held shares after the call |
| 13 | Device registry: a concurrent `last_seen` update could win the settings merge over a revocation and "un-revoke" a device | Revocations live under their own setting name that is never cleared (device-management.md 3.3) |
| 14 | Identity rotation after revoking a device: the revoked device holds the old identity and could sign a competing succession | Two successions are refused; one is accepted only after a voice check (device-management.md 4.4) |
| 15 | Secure send: `send_id` alone (from logs or a referrer) could burn views, and a mistyped passphrase would burn the only view | Opening needs a proof derived from the key and passphrase; wrong proofs never use a view (secure-send.md 3) |
| 16 | Reproducible builds: the first draft verified the signature with a binary not yet built | Build from the tag first, then verify with that build (reproducible-builds.md 5) |
| 17 | Emergency sheet: the code is shown once and not stored, so a sheet cannot reprint the existing code | Each sheet makes a new recovery slot; the old one goes only after the new code is typed back |
| 18 | Panic: the first draft let the standby key (readable from a powered-off device on platforms without hardware sealing) sign **revocation notices**, which locked devices act on at once. A thief could "revoke" every other device in those caches and silence their later panics | Revocation notices need the device key, which needs the vault key; locked devices cache device signing keys to check them (panic-lock.md 3.1, 3.4) |

### Residual risks that remain by design

- Split recovery: `k` colluding holders can open the vault; a convincing
  impersonation of the owner can obtain shares.
- Emergency access: the owner's server plus the grantee can skip the wait.
- Travel mode: not deniable (the count of hidden collections shows); old
  copies outside the app's reach; devices without hardware key storage may
  leave recoverable remnants.
- Panic lock: offline devices and devices with no network are not reached;
  cloud-only setups depend on the server delivering.
- Activity log: evidence, not prevention; someone with the vault key can
  delete history (it shows as a gap).
- Secure send: the link is as safe as the channel that carries it, and a
  hostile server can serve a modified recipient page.
- Item re-auth: Ask again is a policy; it does not stop someone who has the
  vault key.
- Reproducible builds: the pinned compiler itself is trusted.
