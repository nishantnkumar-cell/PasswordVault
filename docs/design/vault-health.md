# Vault health (offline)

Status: built: analysis, filter (`fuse.rs`, `breach.rs`, `tools/breach-filter`), 2FA list, change-password link, CLI report, chunked hand-off to `vaultd` with verification and no-downgrade (`vault health install DIR`), Health pages with Dismiss on the desktop, Android and iOS, and `.github/workflows/breach-filter.yml` (written, never run). Not built:

- **Download / Update in the apps and `vault health download|update`** (section 5). Open decision: the app's TLS offers only X25519MLKEM768, and `api.github.com` and `github.com` refused that handshake on 2026-12-16 (the asset hosts accepted it). The post-quantum rule is not weakened meanwhile; the three files are downloaded by hand.
- **The breach list on phones**: their pages show the other groups only.
- **Exposed to a revoked device** and **Not checked** groups (the features they report on are not built).
- **`vault health build-filter`** (section 5): a self-built file has no release signature, so `vaultd` would refuse it.

The list is published as its own release `breach-list-YYYY-MM-DD` (not marked latest) with its own signed `SHA256SUMS.txt`, built from the whole range API. Dismiss reasons are `breached`, `reused`, `weak`, `old`, `two-step`; a reused group with fewer than two undismissed logins is not shown. The phone pages cover this person's own items, not shared collections. Index and shared building blocks: [README.md](README.md).

Find weak, reused, old and breached passwords, and logins that could use
two-step sign-in, **without sending anything about the passwords over the
network**: no hashes, no hash prefixes, no site lists.

## 1. What exists today, and what changes

Before slice 1, `vault health` (crates/vault-cli/src/health.rs) ran in
the CLI on items fetched through `vaultd` and found reused, weak and old
passwords and logins without TOTP; `--online` checked the Have I Been Pwned
range API with the first 5 hex characters of each password's SHA-1
(k-anonymity). **Slice 1 is built**: the analysis is in
`vault-core::health`, run by `vaultd` (`Request::Health`), and `--online`
is gone.

The owner's rule is that the vault never sends hashes or prefixes. So:

- **`--online` is removed.** The flag stays one release as an error that
  explains the offline check; the user guide (chapter 3, "Password health")
  is updated.
- The analysis moves into `vaultd` (`vault-core::health`), so the client no
  longer needs every password: it receives item ids and reasons only.
- New: offline breach check from a downloaded filter, a 2FA list shipped
  with the app, "exposed to a revoked device" marks (device-management.md),
  `.well-known/change-password` links, and a desktop and phone page.

## 2. User-visible behaviour

- **Health** page (desktop sidebar, phone tab) and `vault health`: groups
  with counts and the items in each (titles only, never passwords):
  - **Likely breached** — the password is probably in the Pwned Passwords
    list. The page says plainly: "About 1 in 256 passwords that were never
    leaked is also flagged here. Changing a flagged password is still
    safe."
  - **Reused** — the same password on several logins (also across the
    person's shared and travel collections, shown with where);
  - **Weak** — the existing strength check;
  - **Old** — not changed for over a year (from password history, else
    `modified`);
  - **Two-step available** — the site supports TOTP (from the shipped list)
    and the login has no TOTP;
  - **Exposed to a revoked device**;
  - **Not checked** — sealed items (item-reauth.md), shown as a count.
- Each item has **Change password** which opens
  `https://<origin>/.well-known/change-password` in the browser (section 6),
  and **Dismiss** (per reason, stored in the item as hidden field
  `Vault health dismissed <reason>`).
- **Breach list**: Settings → Health → *Download breach list* (about 1.1 GB,
  section 5), the same file on computers and phones. Shows its date and size; *Update*
  checks for a newer one when the person asks, never on its own.

## 3. Data formats

### 3.1 Health report (IPC, no secrets)

```rust
struct HealthReport {
    checked: u32,
    breached: Vec<(ItemId, BreachHit)>,   // BreachHit: Certain | Likely (filter hit only)
    reused: Vec<Vec<(ItemId, Option<[u8; 16]> /* collection */)>>,
    weak: Vec<ItemId>,
    old: Vec<(ItemId, u64 /* last changed */)>,
    twofa: Vec<(ItemId, String /* domain */)>,
    exposed: Vec<(ItemId, u64 /* revoked device */)>,
    not_checked: u32,
    filter: Option<FilterInfo>,           // date, size, kind, entries
}
```

### 3.2 Breach filter file (`pwned.svf`)

A **binary fuse filter** (Graf and Lemire, 2022) over the SHA-1 hashes in
HIBP Pwned Passwords, with a small header and a hybrid signature by the
project's release key.

```
off   size   field
0     8      magic "SVFUSE\0\x01"
8     1      fingerprint bits: 8 (the only value accepted)
9     1      arity = 3
10    2      reserved, zero
12    8      seed (u64 LE)
20    4      segment_length (u32 LE)
24    4      segment_length_mask (u32 LE)
28    4      segment_count (u32 LE)
32    4      segment_count_length (u32 LE)
36    8      array_length (u64 LE)
44    8      entries (u64 LE), keys in the filter
52    8      source date (Unix seconds of the HIBP download)
60    32     SHA-256 of the sorted, deduplicated source key list (for reproducing)
92    n      fingerprints (array_length bytes)
92+n  —      end of file
```

Key for a password: `k = u64 LE of SHA-1(UTF-8 password)[0..8]`, then the
standard binary-fuse `mix(k, seed)`; SHA-1 is what HIBP publishes, and its
output is already uniform, so the first 8 bytes are a good 64-bit key.

The file is a release asset listed in the release's `SHA256SUMS.txt`,
which is signed as `SHA256SUMS.txt.sig` (ML-DSA-65 + Ed25519, both halves
required) by the release-signing work. `vaultd` checks the signature over
`SHA256SUMS.txt` with the release public key built into it, then the file's
SHA-256 against its line there. No separate signature file or context.

### 3.3 2FA list (built into the app)

`crates/vault-core/data/twofa.bin`: sorted list of registrable domains whose
entry in **2factorauth/twofactorauth** (the data behind 2fa.directory)
lists `totp` among its methods, one per line, about 1,500 domains, under
40 KB. Licence: the repository's data is MIT **(verify the current licence
file before shipping; record it in THIRD-PARTY-NOTICES)**. Rebuilt at
release time by `contrib/release/twofa.py` from a pinned commit of that
repository; the commit hash is in the release notes. Matching uses the
login's URLs reduced to the registrable domain with the existing `psl`
crate.

## 4. Keys and labels

No secret keys. Hashing only:

| Use | Function |
| --- | --- |
| Filter key | SHA-1 (as HIBP), first 8 bytes |
| Reuse detection in memory | compare `HMAC-SHA256(K_run, password)` where `K_run` is random per run, so the table of duplicates in memory never holds a stable hash |
| Filter integrity | SHA-256 listed in the signed `SHA256SUMS.txt` (release key) |

No new labels.

## 5. Breach list: source, size, error rate, updates

**Source.** Have I Been Pwned's *Pwned Passwords* (Troy Hunt), SHA-1 version,
downloaded with the official `PwnedPasswordsDownloader` or the range API in
full (every prefix, so the download itself reveals nothing about the
person's passwords). Licence: **Creative Commons Attribution 4.0**
**(verify)**; attribution goes in the app's About page and the filter's
release notes. Count at the last check: about 0.9 to 1 billion distinct
hashes **(verify the current count when building)**.

**Filter size and error rate** for `N ≈ 1.0 × 10^9` keys (binary fuse,
arity 3, 8-bit fingerprints, about 9 bits per key): **about 1.13 GB**, false
positive rate **1/256 ≈ 0.39 %**. This one filter is used everywhere
(decision 6 in README.md); there is no exact 16-bit variant.

For a vault of 500 logins about two passwords are flagged wrongly on
average. So a hit is always shown as **"likely breached"**, and the page
states the rate in plain words: "About 1 in 256 passwords that were never
leaked is also flagged. Changing a flagged password is still safe." The
advice (change it) is harmless either way.

**Where the filter comes from.**

1. **Recommended**: built by the project's release workflow from the HIBP
   download, deterministic (fixed seed search order, sorted keys), published
   as the release asset `pwned.svf` (under GitHub's 2 GiB asset limit, one
   file), listed in that release's signed `SHA256SUMS.txt`, every quarter.
   The app downloads `SHA256SUMS.txt`, `SHA256SUMS.txt.sig` and `pwned.svf`. Downloading from GitHub sends nothing about passwords.
2. **Do it yourself**: `vault health build-filter --from DIR` builds the
   same file from a local HIBP download; the source-list hash in the header
   lets anyone check that their build matches the published one.

**Updates.** Only when the person presses *Update*: the app asks the GitHub
releases API for the newest filter asset and hands it to `vaultd` as above. No background checks, so no periodic network traffic
that shows the app is installed. Old filter kept until the new one verifies.

**Reading.** `vaultd` does **not** memory-map the file: it runs under
`mlockall`, which would try to lock a 2 GB mapping into RAM. It keeps the
file open and reads the three fingerprint positions of each lookup with
`pread`, about 1,500 lookups for a vault of 500 logins. The file is a
public list, but **which positions are read** depends on the passwords, so
the reads must not be observable:

- the file is mode 0600, owned by `vaultd`'s own user, in its data
  directory, so no other account can open it, map it or test its pages in
  the page cache (`mincore`, `preadv2` with `RWF_NOWAIT` need a file
  descriptor);
- each lookup reads the **whole 4 KiB block** that holds each of its three
  positions (no finer-grained access pattern), plus **three decoy blocks**
  chosen uniformly at random, in shuffled order;
- after a run, `posix_fadvise(POSIX_FADV_DONTNEED)` on the whole file (and
  the macOS/Windows equivalents: `F_NOCACHE`, `FILE_FLAG_NO_BUFFERING` on a
  second handle) so the run leaves no cached pages to probe later;
- what remains is an attacker who can see another process's page cache or
  block I/O (root, A4), which is out of scope.

**Getting it to `vaultd`.** `vaultd` has no network access and its state
directory is not writable by clients. The client (CLI or desktop app)
downloads to its own temporary file and streams it to `vaultd` over the
paired socket in 1 MiB chunks (`HealthFilterBegin/Chunk/Commit`); `vaultd`
writes `<data>/pwned.svf.tmp` (mode 0600), verifies size, header and
signature, and renames it over the old filter. **No downgrade**: `vaultd`
refuses a filter whose header version is older, or whose source date (header
offset 52) is older or equal, than the installed one's (equal is refused
unless the bytes are identical, a no-op). A signed but older filter, replayed
by a mirror or a compromised network path, is therefore refused; the person
can only go back by deleting the installed filter on purpose.

## 6. `.well-known/change-password`

The W3C *A Well-Known URL for Changing Passwords* lets a site redirect
`/.well-known/change-password` to its real page. The app builds
`https://<origin of the login's first URL>/.well-known/change-password` and
opens it in the default browser when the person presses the button. It
**never** fetches it itself to check whether the site supports it: probing
would tell each site, and any network observer, which accounts the vault
holds. If the site does not support it, the browser shows the site's 404,
and the item's own URL is offered next to the button.

## 7. Compatibility with older versions

- No format change. `Vault health dismissed …` fields show as hidden fields
  in older versions (as `Vault reauth`, item-reauth.md 6).
- Older CLIs keep `--online` until upgraded; the new vaultd does not
  provide anything new to them. The removal is in the release notes.

## 8. Threat model

| Actor | Attack | Protection | Residual risk |
| --- | --- | --- | --- |
| Network observer, HIBP, Cloudflare | Learns which passwords are checked | Nothing about passwords is sent: no hashes, no prefixes | None |
| Network observer | Learns that the person uses Secret Vault and downloaded a breach list | Download only on request | Accepted |
| Sites | Learn which accounts are in the vault | No probing of `.well-known` | A click on *Change password* visits the site, as the person intends |
| Tampered filter (A5, malicious mirror) | Hides breached passwords or flags good ones | `SHA256SUMS.txt.sig` checked with the release key, then the file's hash; header bounds checked | A compromised release key (release-signing design) |
| A3 same-user malware | Reads the report | IPC requires pairing; the report has ids, not passwords | As A3 today |
| Another local account or process | Learns which passwords were checked by watching which filter pages are read or cached | File 0600 for `vaultd`'s user only; whole-block reads plus decoys; cache dropped after each run | Root (A4) |
| Mirror or network path | Serves an older signed filter so new breaches are missed | Source date and version must be newer than the installed filter's | A person who deletes the filter and installs an old one by hand |
| Memory | Reuse table holds password hashes | Per-run HMAC key, zeroized | A4 during the run |
| A6 quantum | Forges a filter signature | ML-DSA-65 + Ed25519 | None known |

## 9. Quantum safety

No public-key cryptography is used except the filter's signature, which is
hybrid ML-DSA-65 + Ed25519 with both halves required. SHA-1 is used only
because HIBP publishes it, as a lookup key, not for security; collisions do
not matter here (a collision could only cause a false "breached").

## 10. Failure and recovery cases

| Case | Behaviour |
| --- | --- |
| No filter downloaded | Breach group says "download the breach list to check" |
| Filter signature fails | Refused; the old filter stays |
| Disk full | Download stops, temp file removed |
| Filter older than a year | Shown with its date, suggesting an update |
| Phone storage | Same 1.1 GB file; optional, can be deleted |

## 11. Tests

- Filter: build from 1 million synthetic keys with a fixed seed; every key
  found; measured false-positive rate within 10 % of theory on 10 million
  non-members; file bytes stable (golden SHA-256).
- Downgrade: an older (or same-date, different) signed filter refused;
  identical filter accepted as a no-op; deleting the filter allows any.
- Access pattern: a lookup reads whole 4 KiB blocks plus three decoys; file
  created 0600 and owned by `vaultd`'s user; `POSIX_FADV_DONTNEED` issued
  after each run (syscall trace test on Linux).
- Header bounds: truncated, wrong sizes, `array_length` not matching file
  length, unknown version → refused before mapping.
- Signature: `SHA256SUMS.txt.sig` with one half bad, hash line missing or
  different, a 16-bit filter refused.
- Health logic: existing `health.rs` tests move to `vault-core::health`;
  new cases for collections, sealed items, exposed marks, dismissals.
- 2FA list: matching by registrable domain (subdomains, `co.uk`, IP hosts
  ignored).
- No network: a test runs `vaultd` health with network namespaces off
  (Linux CI) and the CLI with `--online` returns the explanatory error.

## 12. Implementation plan

1. **Move analysis into vault-core/vaultd, drop `--online`** —
   `crates/vault-core/src/health.rs` (new, from `crates/vault-cli/src/health.rs`),
   `vaultd` `Health` request, CLI prints the report; user guide chapter 3;
   brief.md section 12 (it still names "breach checks via k-anonymity").
2. **Binary fuse filter** — `crates/vault-core/src/fuse.rs` (new; about 400
   lines, no new dependency), reader with bounds checks, builder for tools.
3. **Filter builder and release job** — `tools/breach-filter/` (new binary
   using `fuse.rs`), quarterly GitHub workflow
   `.github/workflows/breach-filter.yml`, published as a release asset in
   the signed `SHA256SUMS.txt`.
4. **Download and verify** — `vault health download|update`
   (`crates/vault-cli`), chunked hand-off and verify in `vaultd`
   (`crates/vaultd/src/daemon.rs`, `store.rs`).
5. **2FA list** — `contrib/release/twofa.py`, `crates/vault-core/data/twofa.bin`,
   THIRD-PARTY-NOTICES.
6. **Pages** — desktop `crates/vault-gui/src/app/health.rs` (new), phones.

## 13. Open questions

- Should passkey support (passkeys.directory) also be listed, as "this site
  accepts passkeys"?

Decided (README.md): the 1.1 GB filter everywhere, published by the project
and covered by the signed release checksums; `--online` removed.
