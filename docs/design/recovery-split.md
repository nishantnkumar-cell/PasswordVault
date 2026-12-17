# Split recovery (k-of-n shares among trusted people)

Status: **Designed**; slice 1 of section 10 is **built** (`crates/vault-core/src/shamir.rs`: GF(256), split, combine, share encode/parse, printed form, with the section 9 test vectors). The rest is not built. Index and shared building blocks: [README.md](README.md).

A person gives pieces ("shares") of a recovery secret to trusted people, such
as a partner, a sibling and a friend. Any `k` of the `n` holders together can
rebuild the secret and open the vault; fewer than `k` learn nothing about it.
Default 2-of-3.

> **Box binding.** Where this document writes a binding as `a || b`, it means
> `Bind { recipient_fp, ids }` of [format.md](../format.md) 8.1: the
> recipient's fingerprint goes in `recipient_fp`, the other values in `ids`
> in the order written, fixed-size numbers as little-endian bytes.

## 1. User-visible behaviour

- **Set up** (Settings → Recovery → *Split recovery*, or
  `vault recovery split --holders 3 --needed 2`): the person picks `n`
  holders (2 to 10) and `k` (2 to `n`). Each holder is either
  - a Secret Vault user, chosen from their sharing card (the same card as
    family sharing, [sharing.md](../sharing.md)) and checked by reading safety
    codes aloud, or
  - a person without the app, who gets a **printed share** (made in memory,
    as the emergency sheet is, [emergency-sheet.md](emergency-sheet.md)).
- The app makes a new recovery secret just for this split. It is **never
  shown whole**. A new recovery slot is added to the vault for it, labelled
  "Split recovery, 2 of 3, made 2026-12-08".
- Each app holder gets a **share envelope** (`svshare1.…`) by any channel
  (chat, mail, file). It is encrypted to them and signed by the owner. Their
  app shows "Recovery share from Asha (safety code …)" and keeps the share
  inside their own vault.
- **Recover** (on a device with the vault file but no working password, from
  the unlock screen: *Recover with trusted people*):
  1. The app shows a **recovery request** (`svrreq1.…`, also a QR code) and its
     six-group safety code.
  2. The person sends the request to `k` holders and phones or meets them.
     Each holder opens it, **types the safety code the person reads to them**
     (the app refuses to continue until it matches), and their app returns a
     **response** (`svrresp1.…`) encrypted to that request only.
  3. Holders with a paper share read it to the person, who types it in (the
     per-share checksum catches typos at once).
  4. With `k` shares the app rebuilds the secret, opens the vault, and makes
     the person set a new master password. It then offers to re-split, since
     the holders who helped now know a recovery has happened.
- **Holder leaves or is no longer trusted** (Settings → Recovery → the split →
  *Replace*): a new secret and new shares for the new holder set; the old
  slot is removed. With "I no longer trust someone" ticked (the default when
  a holder is removed rather than added), the vault key is also rotated
  (format.md 6.4).
- The list shows each split: holders (names and safety codes), `k`, `n`, date,
  and whether its slot is still in the vault.

Limits: at most 2 active splits per vault (each uses one of the 32 slots),
`2 <= k <= n <= 10`. `k = 1` is refused: that is just giving people copies of
a recovery code, which the ordinary recovery code already covers.

## 2. Data formats

All integers little-endian unless stated; `postcard` as in format.md 1.

### 2.1 Share (56 bytes)

```
off  size  field
0    1     version = 0x01
1    1     k            (2..=10)
2    1     n            (k..=10)
3    1     x            (1..=n), the share's evaluation point
4    16    set_id       = the split's Recovery slot id (format.md 3, KeyslotMeta.id)
20   32    y            the share value, one GF(256) element per secret byte
52   4     check        = SHA-256("vault/share-check/v1" || bytes[0..52])[0..4]
```

`check` is computed over the share only. For `k >= 2`, `y` is uniformly
random and independent of the secret, so the checksum reveals nothing about
the secret either (it is a function of public metadata and uniform noise).

**Printed form**: `SVS1-` followed by Crockford Base32 of the 56 bytes (90
characters), in groups of six, the same alphabet and input rules as the
recovery code (format.md 7). Paper also carries the share as a QR code of the
same text, and the human facts (holder name, "share 1 of 3, any 2 needed",
date). The facts are not secret.

### 2.2 Recovery secret

32 bytes from `getrandom`. It is the secret of an ordinary `Recovery` slot
(format.md 4.3, `KEK = HKDF(recovery_secret, salt, "vault/kek-recovery/v1" || id)`).
No new slot type: any version that opens recovery slots can open this one
once the secret is rebuilt, and the rebuilt secret can be shown as an
ordinary recovery code (format.md 7) if the person needs to use an older
version.

The owner's vault also keeps the secret, so a revoke that is not caused by a
leaked vault key can re-wrap the slot (section 4.5). Setting
`recovery-split/<32 hex set_id>` (format.md 5.2), value `postcard(SplitRecord)`:

```rust
struct SplitRecord {
    version: u8,                 // 1
    set_id: [u8; 16],
    k: u8, n: u8,
    secret: [u8; 32],            // zeroized after use; inside the encrypted body only
    created: u64,
    holders: Vec<Holder>,        // n entries, by x
    state: u8,                   // 1 = active, 2 = needs re-split, 3 = retired
}
struct Holder {
    x: u8,
    name: String,                // <= 64 bytes
    identity: Option<[u8; 32]>,  // sharing identity fingerprint; None = paper
    delivered: u64,              // 0 until the owner confirms delivery
}
```

About 300 bytes for 10 holders, well under the 16 KiB setting limit.

### 2.3 Share envelope to a holder (`svshare1.`)

`svshare1.` + base64url (no padding) of `postcard(ShareDelivery)`:

```rust
struct ShareDelivery {
    version: u8,                 // 1
    owner: Vec<u8>,              // owner's encoded PublicIdentity (3200 bytes)
    owner_name: String,          // <= 64
    holder: [u8; 32],            // holder's identity fingerprint
    created: u64,
    label: String,               // e.g. "Asha's vault", <= 64
    sealed: Vec<u8>,             // XWingBox (README B1) of the 56-byte share
    sig: Vec<u8>,                // 3373 bytes, owner's hybrid signature
}
```

`sig` covers `postcard` of every field before it, context
`secret-vault/share/v1`. The box uses `label = "vault/share-wrap/v1"`,
`bind = owner_fp || holder_fp || set_id`, `aad = u64(created)`.
Size about 7.9 KB, 10.5 KB as text. Too big for a QR code; it is sent as text
or a file.

Holder's storage: setting `held-share/<32 hex set_id>` in the holder's own
vault, value `postcard({ owner_fp, owner_name, owner: PublicIdentity bytes, label, share: [u8; 56], received: u64 })`.

### 2.4 Recovery request (`svrreq1.`) and response (`svrresp1.`)

```rust
struct RecoveryRequest {
    version: u8,                 // 1
    set_id: [u8; 16],
    eph_pk: Vec<u8>,             // X-Wing public key, 1216 bytes, made for this recovery
    created: u64,
    nonce: [u8; 16],
}
request_fp   = SHA-256("vault/recovery-request-fp/v1" || postcard(RecoveryRequest))
safety code  = identity::safety_code(request_fp)   // six groups of four digits

struct RecoveryResponse {
    version: u8,                 // 1
    request_fp: [u8; 32],
    holder: Vec<u8>,             // holder's encoded PublicIdentity
    sealed: Vec<u8>,             // XWingBox to eph_pk of the 56-byte share
    sig: Vec<u8>,                // holder's hybrid signature, context secret-vault/share-return/v1
}
```

Box: `label = "vault/share-return/v1"`, `bind = request_fp || holder_fp`,
`aad = set_id`. A request is about 1.27 KB (1.7 K characters as text). It is
shown as text and as a large binary-mode QR code (error correction L, well
under the 2,953-byte limit of version 40; dense, so scanning from a screen
works better than from paper), so
text is the main path. A response is about 7.9 KB and travels as text or a
file.

The recovering device keeps the ephemeral secret in `vaultd`'s state
directory (`recovery-request`, mode 0600, owned by `vaultd`'s user) until
recovery ends, is cancelled, or 14 days pass. It must survive restarts,
because collecting shares can take days.

## 3. Key derivations and labels

| Use | Derivation | Label |
| --- | --- | --- |
| Shamir split | GF(2^8) with the AES polynomial `x^8 + x^4 + x^3 + x + 1` (0x11B); a random degree `k-1` polynomial per secret byte, coefficients from `getrandom`; `y_i = f(x_i)` | none (no key derivation) |
| Share checksum | `SHA-256(label || share[0..52])[0..4]` | `vault/share-check/v1` |
| Slot KEK | unchanged, format.md 4.3 | `vault/kek-recovery/v1` |
| Delivery box | README B1 | `vault/share-wrap/v1` |
| Return box | README B1 | `vault/share-return/v1` |
| Request fingerprint | `SHA-256(label || postcard(request))` | `vault/recovery-request-fp/v1` |
| Signatures | hybrid, identity.rs | contexts `secret-vault/share/v1`, `secret-vault/share-return/v1` |

GF(256) arithmetic is constant time: multiplication is the 8-round
shift-and-add loop with masks (no lookup tables, so no cache-timing leak),
and inversion is `a^254` by a fixed square-and-multiply chain. Combining is
Lagrange interpolation at `x = 0`.

## 4. Protocol

### 4.1 Split

1. Vault unlocked; ask for a fresh factor proof (master password or FIDO2),
   as for adding a slot.
2. `secret <- getrandom(32)`; add a `Recovery` slot for it (format.md 6.2,
   then test-unlock it). `set_id` is the new slot id.
3. For each secret byte `j`: coefficients `a_1..a_{k-1} <- getrandom`;
   `y_i[j] = s[j] + a_1 x_i + ... + a_{k-1} x_i^{k-1}` in GF(256), for
   `x_i = 1..n`.
4. Build each share (2.1). Zeroize the coefficients.
5. For each app holder: check their card (`PublicIdentity::check`), require
   the safety-code exchange (as for family sharing), seal the share to their
   X-Wing key, sign, output `svshare1.…`. For each paper holder, render the
   printed share in memory (emergency-sheet.md section 4).
6. Store `SplitRecord` (2.2), label the slot, write, sync.
7. Show per-holder "delivered?" check boxes. The split is marked active once
   the owner ticks at least `k`.

### 4.2 Holder receives

1. Parse; check lengths; `owner.check()`; verify `sig` (both halves).
2. Check `holder` is this person's fingerprint; open the box with this
   person's identity.
3. Check the share's checksum and `2 <= k <= n`, `1 <= x <= n`.
4. Show the owner's name and safety code; the holder confirms it is the
   person they expect (the code was read aloud at card exchange, or now).
5. Store `held-share/<set_id>`. A second envelope for the same `set_id`
   from the same owner replaces it only if `created` is newer.

### 4.3 Recover

1. The recovering device has the vault file (backup, synced copy, or a cloud
   join, docs/cloud-sync.md) and finds the `Recovery` slot ids in its header.
   The user picks *Recover with trusted people* in a client paired with
   `vaultd` (pairing is approved in `vaultd`'s own window, as today); the
   device makes an
   ephemeral X-Wing key and a request for the slot. If there are several
   recovery slots, the request names none of them yet: `set_id` is all zero,
   and the first returned share tells which split is meant.
2. Each holder's app: parse; show the request; **require the holder to type
   the six-group code that the requester reads to them**; look up
   `held-share/<set_id>` (when the request's `set_id` is zero, the
   request does not say whose vault it is, so the holder picks the owner from
   their list of held shares, by name, after the call); seal it to
   `eph_pk`; sign; output the response. The holder's app logs the release
   (activity-log.md) and shows "You released your share of Asha's recovery on
   …".
3. The recovering device opens each response, checks signature, checksum,
   `set_id` agreement, distinct `x`, same `k` and `n`.
4. With `k` shares: combine; derive the KEK for slot `set_id`; the slot's
   key commitment (format.md 4.4) tells at once whether the secret is right.
   If it is wrong and more than `k` shares are present, try each `k`-subset
   (at most `C(10,5) = 252` tries, each one HKDF and one HMAC) and report the
   share(s) that are in no working subset as **bad**.
5. Unlock, verify the header MAC, require a new master password (a new
   password slot, format.md 6.2), and offer: remove the old password slot,
   revoke (if the person thinks the password was stolen), and re-split.
6. Zeroize the rebuilt secret, shares and ephemeral key; delete
   `recovery-request`.

### 4.4 Replace a holder, re-split, retire

- **Re-split**: run 4.1 for the new holder set; then remove the old slot
  (format.md 6.3) and mark the old record retired (kept 90 days for the
  list, with its `secret` zeroed). Old shares then open nothing in the
  current file.
- **"I no longer trust someone"**: as above, then revoke (format.md 6.4) so
  the vault key changes; this protects against the old holders getting hold
  of an older copy of the file later (old copies still carry the old slot).
- Holders' apps are told nothing automatically (there is no channel to
  them). The owner's app reminds the owner to tell old holders they may
  delete the share; a share from a retired set is harmless.

### 4.5 Interaction with revoke

`vault revoke` keeps only slots for which it is given a credential
(`Request::Revoke { keep }`). A split slot has none at hand, so:

- If the user says the **vault key may be known** to someone (a device lost
  while unlocked, a revoked device, malware): the split's record is marked
  "needs re-split", its slot is dropped, and the app asks the owner to
  re-split. A key holder could have read `secret` from the body.
- Otherwise (a FIDO2 key lost, a password changed): `vaultd` passes the
  stored `secret` as the credential for the split slot, so the slot is
  re-wrapped under the new vault key with the same secret and shares stay
  valid.

The revoke screen asks this question for factor revokes, defaulting to
"may be known" unless the revoke is for a lost FIDO2 key or a forgotten
password. **Device revocation (device-management.md) always counts as "may be
known"**, with no option: a revoked device had the body, and so the secret.

## 5. Compatibility with older versions

- The slot is an ordinary `Recovery` slot: older versions parse, list and
  open it (given the rebuilt secret as a recovery code).
- `recovery-split/*` and `held-share/*` are settings: older versions keep
  them through every merge and write (format.md 5.2) without reading them.
- An older version that runs a revoke drops the split slot without asking.
  The next new version to unlock sees an active `SplitRecord` without its
  slot and asks: "Your split recovery stopped working after a revoke on
  another device. Re-split, or restore it (only if the vault key was not
  exposed)?"

## 6. Threat model

| Actor | Attack | Protection | Residual risk |
| --- | --- | --- | --- |
| One holder (or `k-1` colluding) | Learn the secret from their shares | Shamir: any `k-1` shares are independent of the secret (information-theoretic) | None for the secret. They learn that a split exists, `k`, `n` and their own `x` |
| `k` colluding holders | Rebuild the secret and open the vault | Inherent: this is the trust the owner gives. Choose holders who do not know each other well; the activity log on the next unlock shows the recovery | Accepted |
| Impostor asks a holder for their share ("I lost my password") | Social engineering | Holder must type the safety code of the actual request read by the requester; the guide says to confirm by voice or in person, never by text; the response is encrypted to the request's ephemeral key, so a copied response is useless to anyone else | A holder who is convinced by a good impersonation (voice clone) releases a share; needs `k` such holders |
| Attacker swaps the request in transit | Gets shares encrypted to their own key | Safety code check of the request at each holder | Holder who skips the check |
| Holder's device stolen | Share read | Share is in the holder's encrypted vault (A1 for them) | As A1 for the holder |
| Malicious holder returns a wrong share | Recovery fails | Slot key commitment detects; with `k+1` shares the bad one is identified | Denial of service if fewer than `k` honest holders |
| Attacker with the vault key (A3/A4 on an unlocked device) | Reads `secret` from the body, keeps access after a revoke | Revoke with "key may be known" drops the slot and forces a re-split | Old file copies stay openable with the old secret, as any revoke (format.md 6.4) |
| Former holders + an old file copy | Open the old copy | Re-split with "no longer trust" rotates the vault key; new data is safe | Data in the old copy (accepted, same as revoke) |
| Server, A7 | Read envelopes | Envelopes do not go through the server; even if they did, they are X-Wing sealed | None |
| A6 quantum | Harvest envelopes now | X-Wing (ML-KEM-768 part); paper shares have no public-key crypto | None known |
| Typo on paper | Wrong share | 32-bit checksum per share; Base32 rejects ambiguous input | 1 in 2^32 typo passes the checksum, then fails at the slot commitment |
| Thief of the recovering device during the days of a recovery | Ephemeral secret (state file) plus responses (in chat) rebuild the secret | The state file is readable only by `vaultd`'s user; responses are useless without it; 14-day expiry; cancel deletes it | A1 with the device and the chat history during that window |
| Side channels | Timing of GF(256) operations | Table-free constant-time arithmetic | As section 7 of the threat model |

## 7. Quantum safety

- Shamir secret sharing is information-theoretic: no computational
  assumption, quantum or not.
- Share delivery and return use X-Wing (secure if either ML-KEM-768 or
  X25519 holds) and hybrid ML-DSA-65 + Ed25519 signatures (both halves must
  verify).
- The checksum, KEK, commitment and AEAD are SHA-256, HKDF-SHA256,
  HMAC-SHA256 and XChaCha20-Poly1305 with 256-bit keys: 128-bit security
  under Grover.
- Not covered: whatever channel carries the voice check (a deep-fake voice
  is not a quantum problem, but it is the weakest link).

## 8. Failure and recovery cases

| Case | Behaviour |
| --- | --- |
| Fewer than `k` holders reachable | Recovery impossible by design; the ordinary recovery code or another slot is needed. The set-up screen says this and suggests `n >= k + 1` |
| A holder lost their vault | Their share is gone with it; re-split when noticed (the owner's list shows delivery dates, not liveness) |
| A holder's identity rotated (device-management.md 4.4) | Their stored share still decrypts (it is stored opened). New envelopes go to the new identity |
| Recovering device restarts mid-recovery | The request and ephemeral key persist in `vaultd` state for 14 days |
| Two different requests answered | Each response opens only for its own request; mixing is detected by `request_fp` |
| Duplicate `x` or mixed `set_id` | Refused with a clear message |
| Slot missing (older version revoked) | Section 5 |
| Vault file lost too | Shares alone are not enough; the vault file (backup, sync copy) is needed. The emergency sheet says where copies live |

## 9. Tests and test vectors

Known answer (computed with an independent Python implementation while
writing this design; pin in `vault-core`):

```
GF(256) mul(0x53, 0xCA) = 0x01; inv(0x53) = 0xCA
secret   = 00 01 02 ... 1f                     (32 bytes)
coeffs   = a0 a1 a2 ... bf                     (k = 2: one coefficient per byte)
set_id   = 00112233445566778899aabbccddeeff
share x=1: 0102030100112233445566778899aabbccddeeff a0a0…a0 (32 × a0) 0fbb2cc4
share x=2: 0102030200112233445566778899aabbccddeeff 5b585d5e57545152434045464f4c494a6b686d6e67646162737075767f7c797a b0c9a5fb
share x=3: 0102030300112233445566778899aabbccddeeff fbf9fffdf3f1f7f5ebe9efede3e1e7e5dbd9dfddd3d1d7d5cbc9cfcdc3c1c7c5 7d36fe58
printed x=1: SVS1-041060-8024H3-6H2NCS-VRH6DA-QF6DVV-QZM2GA-1850M2-GA1850-M2GA18-50M2GA-1850M2-GA1850-M2GA18-50M2G0-ZESCRG
any two of the three combine to the secret
```

Tests to write:

- GF(256): exhaustive `mul` against a reference table built in the test;
  `a * inv(a) = 1` for all 255 non-zero `a`; `inv(0)` never called (combine
  refuses duplicate `x`, so `x_j ^ x_i != 0`).
- Property: for random secrets, `k`, `n`, every `k`-subset combines to the
  secret and every `(k-1)`-subset combines to something else.
- Statistical secrecy check: for `k = 2`, the distribution of one share's
  `y` over 100 000 splits of two fixed different secrets is indistinguishable
  (chi-squared), as a guard against a coefficient bug such as reusing a
  coefficient for all bytes.
- Checksum catches every single-character change in the printed form; input
  rules match the recovery code (case, hyphens, spaces).
- Envelopes: tamper each field (signature halves separately), wrong holder,
  wrong request, replayed response for another request, ML-DSA-only and
  Ed25519-only signatures refused.
- Bad-share identification with `k+1` shares, one corrupted.
- Revoke paths of 4.5, and the older-version revoke path of section 5 using
  the golden file of a vault made by the current release.
- Fuzz targets for `Share::parse`, `ShareDelivery`, `RecoveryRequest` and
  `RecoveryResponse` decoders (fuzz/).

## 10. Implementation plan

1. **`vault-core` Shamir** — `crates/vault-core/src/shamir.rs` (new): GF(256),
   split, combine, share encode/parse, printed form; tests and the vectors
   above. No I/O.
2. **`vault-core` X-Wing box** — `crates/vault-core/src/xbox.rs` (new, README
   B1), used by four designs; `identity.rs` gains `pub` sign/verify wrappers
   with a context allow-list. Vectors with a fixed RNG.
3. **Split records and revoke** — `vault-core/src/vault.rs` (settings
   helpers), `vaultd/src/daemon.rs` (`SplitCreate`, `SplitList`,
   `SplitReplace`, revoke keeps split slots per 4.5), `vault-ipc/src/lib.rs`.
4. **Holder side** — `vaultd` (`HeldShareAccept`, `HeldShareRelease`),
   `vault-cli/src/recovery.rs` (new: `vault recovery split|list|replace|hold|release`).
5. **Recovery flow** — `vaultd` (locked-state requests `RecoveryRequestNew`,
   `RecoveryAddResponse`, `RecoveryFinish`, state file), CLI, and the
   desktop unlock screen (`crates/vault-gui/src/app/setup.rs`).
6. **Printed shares** — after emergency-sheet slice 1 (shared renderer).
7. **Desktop pages and phones** — `crates/vault-gui/src/app/recovery.rs`
   (new), `crates/vault-mobile/src/manage.rs`, `mobile/`.
8. **Docs** — format.md sections 7 and 8 (labels), user guide chapter.

## 11. Open questions

- Should paper holders also be allowed to hold an **encrypted** paper share
  (protected by a passphrase the owner tells them), so a found sheet is
  useless alone? It adds a second thing to lose.
- Should the holder's app add a **delay** before releasing (for example 24
  hours with a notification to the owner's devices through the owner's
  server)? Holders are not on the owner's server today.
- Default `k = 2, n = 3`: should the app push `n >= k + 1` harder, or allow
  `k = n`?

Decided (README.md): no passphrase on paper shares, no holder delay, default 2 of 3.
