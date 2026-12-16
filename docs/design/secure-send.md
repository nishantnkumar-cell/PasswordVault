# Secure send (one-time encrypted links)

Status: **First slice built** (2026-12-15): `crates/vault-send` (format, keys, link),
`vault_core::send`, `crates/vault-send-wasm`, the Worker `Send` object and page
(`server/sync`), `vault-cloud` create/list/delete, `vault send` in the CLI, the desktop app's
Send dialog and Sent page (a sidebar page: the app has no Settings screen),
and the `sends` vault setting (format.md 5.2), used by both.
Not yet built: per-item re-auth
before reading a field, `vault-server` routes and the Docker front's handling
of unauthenticated recipients, reproducible-build and release-note hashes,
a real-browser test of the page (tested: the same WASM under Node against the
shared vector, header and hash checks in the Worker tests). Design details
fixed while building: the server derives `argon` from the payload header; a
right proof is also refused during a rate-limit wait; Worker revision 5. Index and shared building blocks: [README.md](README.md).

Send a password, a note or a small file to someone who does not use Secret
Vault, as a link that works once (or a few times) and expires. The
ciphertext sits on the person's **own** sync server (Cloudflare Worker or
Docker); the key travels only in the link's `#fragment`, which browsers do
not send to servers.

## 1. User-visible behaviour

- Item → **Send…** (or `vault send ITEM [--field password] [--text -]
  [--file F] [--views 1] [--expires 24h] [--passphrase]`). Choices:
  - what: one field of an item, the whole item as text, free text, or a file
    up to 1 MiB;
  - views: 1 (default) to 10;
  - expiry: 1 hour to 7 days (default 24 hours);
  - **passphrase** (recommended; default on for passwords): the app makes a
    four-word passphrase, or the person types one; it must be given to the
    recipient another way (phone call).
- The app shows the link
  `https://vault-sync.<sub>.workers.dev/s/<id>#<key>` and the passphrase.
- **Sent items** list (Settings → Sent): what, to whom (a note the sender
  typed), views left, expiry, **Delete now**.
- **Recipient** opens the link: a plain page "Someone sent you a secret with
  Secret Vault. It can be opened 1 time, until 9 Dec 14:00." and a button
  **Reveal** (plus a passphrase box if needed). Only the click (and a correct
  passphrase) uses up a view. The secret shows with Copy and a "this page
  forgets it when closed" note. Files download from memory (`Blob`).
- Link-preview bots (chat apps, mail scanners) that fetch the link see only
  the static page; they never press Reveal (section 4.4).

## 2. Data formats

### 2.1 Link

```
https://<server>/s/<send_id>#<v>.<key>[.p]
send_id : 22 chars base64url of 16 random bytes
v       : "1"
key     : 43 chars base64url of 32 random bytes (link_key)
.p      : present when a passphrase is required (tells the page to ask)
```

### 2.2 Stored object (server)

New Durable Object class `Send`, one object per send, named by `send_id`
(so sends are independent of mailboxes and their limits):

```
meta(k, v):   created, expires (ms), views_left, open_hash (SHA-256 hex of open_token),
              owner_mailbox (32 hex), fails (wrong-proof count), argon (JSON params or empty)
blob:         the sealed payload (2.3), <= 1 MiB + 4 KiB
```

### 2.3 Sealed payload

```
off  size  field
0    8     magic "VSEND\0\0\x01"
8    1     has_passphrase (0/1)
9    3     reserved, zero
12   16    argon_salt (zero when no passphrase)
28   4     m_kib (u32 LE)  \
32   4     t     (u32 LE)   > Argon2id parameters, zero when no passphrase
36   4     p     (u32 LE)  /
40   24    nonce
64   32    commit
96   n     ciphertext = AEAD(K_enc(K), nonce, padded plaintext, aad = bytes[0..96] || send_id)
```

Plaintext: `postcard({ kind: Text | File, name: String (<= 255), mime: String (<= 127), body: Vec<u8> })`,
padded with zeros to the next 1 KiB (text) or 64 KiB (file) after a `u32` length.

## 3. Keys and labels

```
link_key   = getrandom(32)
pp_key     = Argon2id(NFC(passphrase), argon_salt, m_kib, t, p)   (passphrase only; else 32 zero bytes)
K          = HKDF(ikm = link_key || pp_key, salt = send_id, info = "vault/send-key/v1")
open_token = HKDF(ikm = link_key || pp_key, salt = send_id, info = "vault/send-open/v1")
commit, K_enc as format.md 4.4 (labels vault/enc/v1, vault/commit/v1)
```

Argon2id parameters for sends: `m_kib = 65 536` (the format minimum, so a
phone browser can run it), `t = 3`, `p = 1`. Bounds checked by the page:
`m_kib` 65 536 to 262 144, `t` 1 to 10, `p` 1 to 4.

New labels: `vault/send-key/v1`, `vault/send-open/v1`.

The server stores `SHA-256(open_token)`. Consuming a view requires
`open_token`, which needs the link key (and the passphrase when set), so
knowing `send_id` alone (from server logs, a referrer, a proxy) cannot burn
views, and a wrong passphrase is refused **without** using up a view.

## 4. Protocol

### 4.1 Create (sender's device)

1. Build the plaintext from the item (fields read through `vaultd` with the
   usual checks, item-reauth.md applies).
2. Generate `link_key`, `send_id`, optional passphrase and salt; derive `K`
   and `open_token`; seal.
3. `POST /v1/m/<mailbox>/sends` with the device token:
   `{send_id, expires, views, open_hash, blob}`. The mailbox object forwards
   to the `Send` object (Durable Object to Durable Object) and records the
   send id in its own `sends` table (max 50 live sends) for listing and
   deleting.
4. Store in the vault, setting `sends` (format.md 5.2):
   `Vec<{ send_id, created, expires, views, note, what (item id + field) }>`,
   no key. The link is shown once; the vault does not keep `link_key`
   (anyone with the vault key could otherwise re-open live sends).
5. Zeroize `link_key`, `K`, the plaintext.

### 4.2 Recipient

1. `GET /s/<send_id>` → the static page (4.3), the same bytes for every id,
   whether the send exists or not (the page learns that later), with headers
   from 4.3.
2. The page reads `location.hash`, then **immediately** removes it with
   `history.replaceState(null, "", location.pathname)` so it is not left in
   history entries, screenshots of the address bar or a later copy of the URL.
3. `GET /s/<send_id>/info` → `{exists, expires, views_left, passphrase:
   bool, argon}`; no view used.
4. The person clicks **Reveal** (and types the passphrase). The page runs
   Argon2id (WASM), derives `open_token` and `K`, then
   `POST /s/<send_id>/open` with `{"proof": base64url(open_token)}`.
5. Server: constant-time compare of `SHA-256(proof)` with `open_hash`. Wrong:
   `fails + 1` and 403. Wrong proofs **never delete the send** (that would
   let anyone holding the link without the passphrase destroy it): they are
   rate-limited instead. After 5 wrong proofs the send accepts one attempt
   per minute, after 20 one per hour, after 100 one per day; the page shows
   when the next try is allowed, and the sender's *Sent* list shows the
   failure count so the sender can delete the send if it looks attacked.
   Right: Right: decrement
   `views_left`; return the blob; if `views_left` is now 0, delete the blob
   and metadata **in the same request** (before responding), keeping only a
   tombstone `{expires}` so `/info` can say "already opened".
6. The page checks the commitment, decrypts, shows the text or offers the
   file as a `Blob` download; nothing is written to `localStorage`,
   `sessionStorage`, IndexedDB or caches. A *Hide* button clears the DOM and
   the variables.

### 4.3 The recipient page

- Served by the Worker itself from a string built into it; **no third-party
  scripts, fonts, styles or images**; no analytics.
- The page's JavaScript and the WASM module (XChaCha20-Poly1305, HKDF-SHA256,
  Argon2id, SHA-256 — compiled from the same RustCrypto crates `vault-core`
  uses, in a small `vault-send-wasm` crate; no new crypto crates) are
  inline or served from `/s/_/app-<hash>.wasm` with a content hash in the name.
- Response headers on `/s/*`:

```
Content-Security-Policy: default-src 'none'; script-src 'sha256-<page script hash>' 'wasm-unsafe-eval';
  style-src 'sha256-<style hash>'; connect-src 'self'; img-src 'none'; font-src 'none';
  base-uri 'none'; form-action 'none'; frame-ancestors 'none'; require-trusted-types-for 'script'
Referrer-Policy: no-referrer
Cache-Control: no-store
X-Content-Type-Options: nosniff
Cross-Origin-Opener-Policy: same-origin
Cross-Origin-Resource-Policy: same-origin
Permissions-Policy: camera=(), microphone=(), geolocation=(), clipboard-read=()
X-Robots-Tag: noindex, nofollow
Strict-Transport-Security: max-age=31536000
```

- **Subresource Integrity**: the WASM is fetched with
  `fetch(url, { integrity: "sha384-…" })` and compiled with
  `WebAssembly.instantiate` only after the browser has checked the hash; the
  inline script is pinned by its CSP hash. Both hashes are generated at
  build time and checked in CI against the built Worker.
- The page and WASM are built reproducibly (reproducible-builds.md), and
  their hashes are published with each release, so anyone can check that
  the Worker **code** they deployed contains the released page. This gives
  **no assurance against a malicious Worker**: a server that wants to steal
  a link's key can serve the released page to everyone who checks and a
  modified page to the recipient. The design does not claim otherwise
  (section 6).

### 4.4 Link-preview bots and scanners

- `GET` never consumes a view. Only `POST /open` with a valid proof does.
- Bots that run JavaScript do not click buttons; and even a bot that did
  would need the passphrase when one is set (the default for passwords).
- Mail security scanners that rewrite links keep the fragment in most
  products but some drop it; the page then says "this link is incomplete;
  ask the sender to send it again without a link scanner" rather than
  failing silently.

### 4.5 Expiry and deletion

- The `Send` object sets an alarm at `expires` that deletes everything.
- `DELETE /v1/m/<mailbox>/sends/<send_id>` (device token) deletes at once.
- What "deleted" means on Cloudflare: removed from the Durable Object's
  storage; Cloudflare keeps point-in-time recovery data for SQLite-backed
  Durable Objects for a period **(verify: 30 days)**, readable by the
  account holder through the API. The data is ciphertext without the key, so
  this matters only together with the link.
- Docker/workerd and `vault-server`: deleted rows in SQLite; the server runs
  `PRAGMA secure_delete = ON` for the sends database so freed pages are
  zeroed.

## 5. Compatibility with older versions

- The setting `sends` is ignored by older versions.
- The Worker needs revision 3 (`vault cloud update`); `vault-server` needs
  the same routes.
- Nothing in the vault file format changes.

## 6. Threat model

| Actor | Attack | Protection | Residual risk |
| --- | --- | --- | --- |
| A7 server / Cloudflare | Reads the secret | Ciphertext only; key in the fragment, never sent; passphrase via Argon2id | A server that serves a **modified page** that sends the fragment home. Not preventable for a recipient who opens a page served by a hostile server: a check by the sender proves nothing about what the recipient is served. The protection is that the server is the owner's own Worker, and a passphrase given by voice (which a modified page could still capture when typed) |
| Whoever sees the link (chat history, mail archive) | Opens it later | One view, short expiry, passphrase by another channel | Before the recipient opens it, without a passphrase |
| Link-preview bot | Burns the view | GET is harmless; open needs a proof from the key (and passphrase) | A bot that runs JS and clicks and has the passphrase: none known |
| Stranger who guesses `send_id` | Burns or reads | 128-bit id; opening needs `open_token` | None |
| Someone with the link but not the passphrase | Destroys the send by failing on purpose | Wrong proofs are rate-limited, never delete | They can slow the recipient's attempts (the sender sees the failures and can resend) |
| Offline guess of the passphrase | With the link and the blob | Needs the link key too (256-bit); with the link, Argon2id 64 MiB per guess | Weak, typed passphrases; the generated four-word one is about 52 bits |
| Browser extension on the recipient's side | Reads the page | Not preventable | Accepted (stated on the page) |
| Recipient's device | Keeps the secret | Not preventable once shown | Accepted |
| A6 quantum | Records TLS to the Worker and the channel that carried the link | Our protocol uses no public-key cryptography: the key is random, symmetric, 256 bits | If the **link's own channel** (chat, mail) uses classical TLS and was recorded, a quantum attacker gets the key from it later, and the ciphertext from a recorded TLS session to the Worker if that was classical too. A passphrase given by voice defeats this |
| Abuse of the person's Worker for hosting | Phishing pages | Only the person's devices can create sends; content is shown as text or a download, never rendered as HTML | — |

## 7. Quantum safety

- The content key is 256 random bits; encryption is XChaCha20-Poly1305 with
  HKDF-SHA256 and HMAC-SHA256 commitment; passphrase stretching is Argon2id.
  Under Grover this is 128-bit secure.
- The browser cannot do X-Wing (no ML-KEM in WebCrypto, and the recipient
  has no key pair to receive to), so there is no post-quantum key
  exchange; none is needed because the key is not exchanged, it is carried
  in the link. **The link is only as safe as the channel it travels on.**
- TLS between browser and Cloudflare can use X25519MLKEM768 when both sides
  offer it (current Chrome and Firefox do) **(verify for the Worker
  hostname)**; workerd in Docker uses its own TLS settings.

## 8. Failure and recovery cases

| Case | Behaviour |
| --- | --- |
| Recipient's browser lacks WASM or is very old | Page says so; sender can resend as text by voice |
| Argon2id too slow on a phone | 64 MiB, `t = 3` takes about 1 s on a 2020 phone **(verify)**; progress shown |
| View used by mistake (closed the tab) | Sender makes a new one; sends are cheap |
| Server unreachable at create | Nothing stored; nothing to clean up |
| Send list in the vault out of date | List is refreshed from `GET /v1/m/<mailbox>/sends` |

## 9. Tests

- Vectors: fixed `link_key`, passphrase, salt, `send_id` → `K`,
  `open_token`, sealed bytes; shared by Rust and the WASM build (the same
  vector checked in a headless browser test).
- Server (`server/sync/test/sends.test.ts`): GET never decrements; wrong
  proof does not decrement; wrong proofs are rate-limited (5, 20, 100
  thresholds) and **never** delete; last view deletes before
  responding; alarm expiry; 1 MiB limit; 50 live sends per mailbox.
- Headers: CSP and SRI hashes match the built assets (CI fails otherwise).
- Page: fragment removed from history; no storage APIs used (test with a
  proxy that throws on access).
- The built Worker bundle contains the page and WASM with the published
  hashes (CI check of the release artifacts).

## 10. Implementation plan

1. **Format and keys** — `crates/vault-core/src/send.rs` (new): seal/open,
   derivations, vectors.
2. **WASM** — `crates/vault-send-wasm` (new, `wasm32-unknown-unknown`, only
   `vault-core`'s existing crypto crates), build script that emits the
   module, hash and the page with its CSP hash.
3. **Worker** — `server/sync/src/send.js` (new `Send` Durable Object, page,
   routes), wiring in `index.js`, `wrangler.jsonc` (new class, migration),
   tests; `vault-server` repository.
4. **Client** — `crates/vault-cloud/src/lib.rs` (create, list, delete),
   `vault send` in `crates/vault-cli`, Send dialog in `crates/vault-gui`.
5. **Release** — page and WASM hashes in the release notes and SHA256SUMS.

## 11. Open questions

- Should a passphrase be **required** for every send, not just the default
  for passwords?
- Is 1 MiB enough for files (Durable Object storage favours small
  values)?
- Should the recipient be able to **reply** securely (a one-time upload link
  back to the sender)? It would let the person collect a password from
  someone else the same way.

Decided (README.md): passphrase by default for passwords, optional otherwise; files up to 1 MiB.
