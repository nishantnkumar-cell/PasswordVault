# Vault health (offline)

Status: **Designed**, not built. Index and shared building blocks: [README.md](README.md).

Find weak, reused, old and breached passwords, and logins that could use
two-step sign-in, **without sending anything about the passwords over the
network**: no hashes, no hash prefixes, no site lists.

## 1. What exists today, and what changes

`vault health` (crates/vault-cli/src/health.rs) runs in the CLI on items
fetched through `vaultd` and finds reused, weak and old passwords and logins
without TOTP. `--online` checks the Have I Been Pwned range API with the
first 5 hex characters of each password's SHA-1 (k-anonymity).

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
  - **Breached** — the password is in the Pwned Passwords list (or "may be":
    see false positives);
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
- **Breach list**: Settings → Health → *Download breach list* (about 1.1 GB
  compact or 2.3 GB full, section 5). Shows its date and size; *Update*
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
8     1      fingerprint bits: 8 (compact) or 16 (full)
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
92    n      fingerprints (array_length × 1 or 2 bytes, LE)
92+n  —      end; the signature is a separate file pwned.svf.sig
```

Key for a password: `k = u64 LE of SHA-1(UTF-8 password)[0..8]`, then the
standard binary-fuse `mix(k, seed)`; SHA-1 is what HIBP publishes, and its
output is already uniform, so the first 8 bytes are a good 64-bit key.

`pwned.svf.sig` uses the release-signing format (SHA256SUMS.sig on the
`release-signing` branch: ML-DSA-65 + Ed25519 over the file's SHA-256),
with its own signing context `secret-vault/breach-filter/v1` **(to agree
with that branch)**.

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
| Filter integrity | SHA-256 + hybrid signature (release key) |

New label: signing context `secret-vault/breach-filter/v1`.

## 5. Breach list: source, size, error rate, updates

**Source.** Have I Been Pwned's *Pwned Passwords* (Troy Hunt), SHA-1 version,
downloaded with the official `PwnedPasswordsDownloader` or the range API in
full (every prefix, so the download itself reveals nothing about the
person's passwords). Licence: **Creative Commons Attribution 4.0**
**(verify)**; attribution goes in the app's About page and the filter's
release notes. Count at the last check: about 0.9 to 1 billion distinct
hashes **(verify the current count when building)**.

**Filter sizes** for `N ≈ 1.0 × 10^9` keys (binary fuse, arity 3, about
1.125 × fingerprint bits per key):

| Variant | Bits per key | Size | False-positive rate |
| --- | --- | --- | --- |
| Compact (fuse8) | ~9.0 | ~1.13 GB | 1/256 ≈ 0.39 % |
| Full (fuse16) | ~18.0 | ~2.25 GB | 1/65,536 ≈ 0.0015 % |

For a vault of 500 logins, the compact filter flags on average about two
passwords wrongly; the full one about one in 130 vaults has one false
flag. A hit is therefore shown as **"likely breached"** for compact and
**"breached"** for full, and either way the advice (change it) is harmless.
Default: **full on desktops**, **compact on phones**, the person can choose.

**Where the filter comes from.**

1. **Recommended**: built by the project's release workflow from the HIBP
   download, deterministic (fixed seed search order, sorted keys), published
   as release assets `pwned-compact.svf` and `pwned-full.svf` and their
   `.sig`, every quarter. GitHub limits a release asset to 2 GiB, so the full
   filter is published in two parts (`pwned-full.svf.1`, `.2`) that the app
   joins before checking the signature, which covers the joined file. Downloading from GitHub sends nothing about passwords.
2. **Do it yourself**: `vault health build-filter --from DIR` builds the
   same file from a local HIBP download; the source-list hash in the header
   lets anyone check that their build matches the published one.

**Updates.** Only when the person presses *Update*: the app asks the GitHub
releases API for the newest filter asset and hands it to `vaultd` as above. No background checks, so no periodic network traffic
that shows the app is installed. Old filter kept until the new one verifies.

**Reading.** `vaultd` does **not** memory-map the file: it runs under
`mlockall`, which would try to lock a 2 GB mapping into RAM. It keeps the
file open and reads the three fingerprint positions of each lookup with
`pread` (three reads of 1 or 2 bytes), about 1,500 reads for a vault of 500
logins. The file is not secret: it is a public list.

**Getting it to `vaultd`.** `vaultd` has no network access and its state
directory is not writable by clients. The client (CLI or desktop app)
downloads to its own temporary file and streams it to `vaultd` over the
paired socket in 1 MiB chunks (`HealthFilterBegin/Chunk/Commit`); `vaultd`
writes `<data>/pwned.svf.tmp`, verifies size, header and signature, and
renames it over the old filter.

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
| Tampered filter (A5, malicious mirror) | Hides breached passwords or flags good ones | Release-key signature checked before use; header bounds checked | A compromised release key (release-signing design) |
| A3 same-user malware | Reads the report | IPC requires pairing; the report has ids, not passwords | As A3 today |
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
| Phone storage | Compact by default; can be turned off |

## 11. Tests

- Filter: build from 1 million synthetic keys with a fixed seed; every key
  found; measured false-positive rate within 10 % of theory on 10 million
  non-members; file bytes stable (golden SHA-256).
- Header bounds: truncated, wrong sizes, `array_length` not matching file
  length, unknown version → refused before mapping.
- Signature: wrong context, one half bad.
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
   `.github/workflows/breach-filter.yml`, signing with the release key.
4. **Download and verify** — `vault health download|update`
   (`crates/vault-cli`), chunked hand-off and verify in `vaultd`
   (`crates/vaultd/src/daemon.rs`, `store.rs`).
5. **2FA list** — `contrib/release/twofa.py`, `crates/vault-core/data/twofa.bin`,
   THIRD-PARTY-NOTICES.
6. **Pages** — desktop `crates/vault-gui/src/app/health.rs` (new), phones.

## 13. Open questions

- Is a 2.3 GB download acceptable as the desktop default, or should compact
  (1.1 GB, "likely breached") be the default everywhere?
- Should the project host the filter on GitHub releases (simple; the full
  filter needs two parts because of the 2 GiB asset limit), or only provide
  the builder and let each person build from their own HIBP download?
- Should passkey support (passkeys.directory) also be listed, as "this site
  accepts passkeys"?
