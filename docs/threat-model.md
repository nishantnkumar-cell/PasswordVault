# Threat model

Version: 1 (2026-10-17). Scope: v1 as defined in the Vault Project Brief, Revision 2, section 13 (`vault-core`, `vaultd`, `vault-cli`, password / FIDO2 / recovery / TPM slots, browser autofill, TOTP, generator, import). Linux first.

This document is versioned with the code. Any change to the format, IPC, or factor set must update it in the same change.

## 1. Assets

| Asset | Why it matters |
| --- | --- |
| Item data (passwords, TOTP seeds, notes) | The thing users store |
| Item metadata (titles, URLs, usernames) | Reveals accounts and habits |
| Vault key and item keys | Unlock everything |
| Unlock factors (password, FIDO2 credential, TPM-sealed secret, recovery code) | Lead to the vault key |
| Integrity of the vault file | Tampering could plant credentials (phishing via autofill) or remove slots |
| Integrity of autofill decisions | Filling on the wrong origin hands credentials to an attacker |

## 2. Actors

- **A1, offline thief.** Has the disk or the vault file, not the running session. May have a lost FIDO2 key, or the whole laptop including its TPM.
- **A2, remote phisher.** Controls a web origin the user visits, possibly a lookalike domain or a page with injected iframes.
- **A3, same-user malware.** Runs code as the logged-in user, without root.
- **A4, root or kernel attacker** on a running machine.
- **A5, file tamperer.** Can modify the vault file at rest (shared folder, backup medium, the synced copy in a cloud folder) but does not know the factors.
- **A6, future quantum adversary** recording ciphertext today.
- **A10, trusted people**: holders of split-recovery shares and emergency
  contacts (designed, docs/design/). Trusted with a part of access, not all of it.
- **A11, examiner of an unlocked device**: someone who makes the person unlock
  a device and may know the master password (border check, coercion,
  theft while open). Designed for under travel mode and panic lock.

## 3. Trust boundaries

1. `vaultd` (dedicated system user) and everything else on the machine.
2. `vaultd` and its clients (`vault-cli`, `vault-native-host`), over a Unix socket.
3. Browser extension background script and web page content.
4. `vaultd` and hardware (FIDO2 over HID, TPM over `/dev/tpmrm0`).
5. The vault file at rest and `vaultd`'s in-memory state.

## 4. Assumptions

- The OS kernel, `vaultd`'s binary and its update channel are not compromised.
- The CSPRNG (`getrandom`) works.
- The browser enforces its own origin model and gives the extension correct `sender` information.
- The user checks the approval prompts that `vaultd` draws (pairing, secret release).
- Audited crates behave as documented. Items marked (verify) in the brief are not yet confirmed.

## 5. Threats and mitigations

Status: **M** = mitigated by the design, **P** = partially mitigated, **A** = accepted residual risk, **Designed** = a design in [docs/design/](design/README.md) covers it; nothing is built yet.

### A1, offline thief

| Threat | Mitigation | Status |
| --- | --- | --- |
| Brute-force the password from the file | Argon2id (≥ 256 MiB desktop default, bounded 64 MiB to 4 GiB). New password-only slots must pass a strength check (zxcvbn score 3 or more). Every vault starts with a password-only slot, so the hardware factors help only after the user removes it (`vault rm-slot`); `vault slots` warns about it once a key or TPM slot exists | P |
| Has the FIDO2 key but not the password | Password is part of the FIDO2 and TPM slots' KEKs; the FIDO2 key requires its PIN with an on-device retry limit | M |
| Has the whole laptop including TPM | TPM secret needs authValue (PIN) with TPM dictionary-attack lockout, and the password is still required. Same on Windows, where the secret is wrapped to a TPM-bound RSA key with the PIN as its usage auth | M |
| Steals the laptop while quick unlock is available (Windows) | The vault key is in `vaultd` memory, wrapped under a key held with `CryptProtectMemory`; opening it needs Windows Hello (face, fingerprint or Windows PIN, with Windows' own retry limits), and quick unlock ends after its time limit (at most 24 h after a full unlock), on restart, after 3 failed checks and on `vault lock --full`. A thief who can sign in as the user, or read RAM of the running machine, gets what they would get from an unlocked vault | P (opt-in, off by default) |
| Steals the laptop while quick unlock is available (Linux) | As on Windows, but the check is polkit asking for the login password (or a fingerprint or face, where PAM offers one) in the session of the requesting program. Each check is fresh (`auth_self`, no `_keep`); vaultd refuses if polkit would allow without asking. The login password is often weaker than the master password and may be known to others, and a thief who can sign in as the user can answer it: leave quick unlock off where that matters | P (opt-in, off by default) |
| Sniffs the discrete TPM bus | Salted, encrypted HMAC sessions for every unseal (verify `tss-esapi`) | M |
| Reads an automatic snapshot taken before a factor was revoked | The daemon's snapshots keep the slots they had when taken, so they stay readable with the revoked factor. Delete them after a revoke (the guide says how) | A (inherent) |
| Finds the recovery code | Recovery code is a full 256-bit secret and unlocks alone, by design. Users are told to store it offline | A |
| Reads metadata without unlocking | All item metadata and slot labels encrypted; the plaintext header holds only what is needed to try an unlock. Body is padded to hide item count roughly | P (file size and slot count leak) |
| Uses an old copy of the file with a since-revoked factor | Revoking a factor rotates the vault key and gives every item a fresh item key; every later edit gets another new item key, so new data is safe. Old copies stay readable with old factors | A (inherent) |
| Steals an unlocked phone, or a locked one with biometric quick unlock on (iOS, Android) | The app locks after its auto-lock time in the background (default 5 min). The parked vault key in app storage is sealed under a 32-byte wrap key held in the Android Keystore (StrongBox when present) or the iOS Keychain (Secure Enclave-protected, `ThisDeviceOnly`), released only after a strong biometric check, invalidated when a new face or fingerprint is enrolled, and not included in backups. Quick unlock ends after 14 days without the master password, and whenever the vault key is rotated. A thief who can pass the biometric check gets what they would get from an unlocked vault | P (opt-in) |

### A2, remote phisher

| Threat | Mitigation | Status |
| --- | --- | --- |
| Lookalike domain | Full-origin match by default, punycode normalization, homograph warnings | M |
| Phishing page imitating a saved site (homoglyphs, `paypa1.com`, `rnicrosoft.com`, `paypal.com.evil.example`), on a bare IP or plain `http` | `vaultd` compares the page's registrable domain with every other saved login's (`phishing.rs`, public suffix list including private suffixes): UTS #39 skeletons, mixed-script IDN labels, edit distance 1 to 2 on labels of 5 letters or more (none under private suffixes), the saved name as a label or word in front of another site. Two saved sites that imitate each other both warn. Another site's login is never filled on a flagged page, even through the confirmation window; saving a login there needs `vaultd`'s window naming both sites. A password typed by hand that is saved for another site is warned about (trusted input only, value read once in the event handler (a page's own earlier listener can still change it), debounced, rate-limited per site and overall in the page, the extension and `vaultd`; SHA-256 digests compared in constant time, zeroized). Warnings go only to the toolbar badge, the popup and a notification: nothing in the page depends on vault contents, and page checks are cached and rate-limited per site and per tab, and made only once access to websites is given. Unrelated sites a letter apart and companies with several names can be flagged (false positives); lookalikes of sites with no saved login, or of short names, are not caught | P |
| Subdomain takeover on a site using eTLD+1 matching | eTLD+1 matching is opt-in per item only | P |
| Hidden or invisible form harvesting | Fill needs a user gesture; hidden and zero-size fields never filled | M |
| Cross-origin iframe on a trusted page | Top frame or same-origin frames only; a cross-origin frame is filled only after the user picks its origin in the popup and the browser's permission prompt | M |
| Origin spoofed from page content | Origin taken only from browser-provided `sender` data in the background script | M |
| XSS on the legitimate origin | Out of reach: the origin is genuinely correct | A |
| Downgrade to `http` | `https` only unless a per-item override | M |
| Fill on a phone app or page the platform misreports (iOS, Android AutoFill) | Logins are suggested only for a web domain the platform's AutoFill API reports (Android `webDomain`, iOS service identifier), matched with the same origin rules as the browser extension. Native apps and unreported pages get no suggestions; the user searches, and picking a login saved for another site asks for confirmation | P (relies on the browser reporting the domain correctly) |

### A3, same-user malware

| Threat | Mitigation | Status |
| --- | --- | --- |
| Makes `vaultd` run a look-alike helper through the environment (`VAULT_PROMPT`, `VAULT_GUI`, `VAULT_SE_HELPER`) | These paths are used only when absolute, a regular file, not writable by group or others, and owned by the daemon's user or root; otherwise they are ignored with a message. A running daemon's environment cannot be changed by other processes. Malware that can edit the user's shell profile or service unit can still point `VAULT_SOCKET` at its own socket for the clients, which is why the pairing and approval window exist | P |
| Read `vaultd` memory while quick unlock is available (Windows) | The parked vault key and its protected wrap key are in the process, as the vault key is while unlocked. `CryptProtectMemory` keeps it out of crash dumps and the page file, not away from code running in or debugging the process | A (opt-in) |
| Read `vaultd` memory or attach ptrace | Separate system account per person (`vaultd@.service` as `vault-<login>`, so one person's daemon cannot ptrace another's either; the per-user unit does not give this), `PR_SET_DUMPABLE=0`, Yama ptrace scope, no core dumps | M with the system unit, P with the user unit |
| Another approved Secret Service program reads or overwrites an app's entries | Each entry records the program that saved it, and a program sees only its own entries and unowned ones (made before this change, or imported). Identity is the executable path from the bus, so scripts under one interpreter share entries, and D-Bus sender identity is no stronger than for the socket (see below) | P |
| Read the memory or a core dump of a client program (`vault-gui`, `vault-prompt`, `vault`, `vault-native-host`, `vault-gpg`, `vault-sync`) on Linux or macOS | Every program calls `vault_ipc::harden::harden_client` first thing: no core dumps (`RLIMIT_CORE=0`), macOS `PT_DENY_ATTACH` (release builds), and on Linux all memory locked (`mlockall` with `MCL_ONFAULT`) when `RLIMIT_MEMLOCK` is unlimited. Keys, decrypted items and IPC buffers sit in locked pages of their own whatever the limit (`vault_secmem`; Linux keys in `memfd_secret`). Clients stay dumpable on Linux, so vaultd can name them by `/proc/<pid>/exe` in its windows; same-user code may ptrace them (Yama aside) or replace the program before it starts | M against dumps and swap, P against same-user malware |
| Recover plaintext from freed memory (swap, a later dump, a heap read) | Items, vault bodies, IPC frames and the browser helper's JSON replies are encoded into one exactly sized buffer that is wiped when dropped, never a growing `Vec` that leaves partial copies behind; decoding compares the canonical re-encoding in a wiped buffer too. Debug builds assert that no such buffer was reallocated. egui keeps its own copies of text being edited (docs/vaultd.md) | M |
| Read `vaultd`, `vault-gui` or `vault-prompt` memory (Windows) | Process ACL without `PROCESS_VM_READ` for our own user, no Windows Error Reporting dumps, vaultd heap locked out of the page file (docs/windows.md, Memory protection). The owner can rewrite the ACL first, so this raises the cost only | P |
| Another local user connects to `vaultd`, or anyone floods it with connections | The peer's UID (`SO_PEERCRED`, `getpeereid`) or the pipe client's token user is checked on the accepting thread before a thread starts; only the vault's owner is served (with the system unit, each person's daemon serves only that person: `--owner-user`). At most 64 connections are served at once and 4 refusals answered; more are closed. Idle connections end after 10 minutes, unread responses after 60 s (Windows pipes through a watchdog), and frames over 16 MiB are refused before they are read. The per-user socket is 0600 in a 0700 folder, checked at start: vaultd refuses to run if the folder is a symbolic link or the folder or socket has another owner or mode. The system unit's socket is 0666 so its person can reach it; the per-person UID check is the gate there (docs/vaultd.md) | M |
| Connect to the socket and request secrets | One-time client pairing, by proving an unlock method or approved in `vaultd`'s own prompt (one at a time, 10 s cooldown after a decline); fresh user presence for non-allowlisted release; rate limit. The prompt names the peer by the path of its PID, taken from a pidfd on Linux 6.5 and later (`SO_PEERPIDFD`). Allow in the prompt works only after the window has had the focus for 1.2 s, so a stray or scripted click at the moment it appears does not approve | P |
| Impersonate a paired client binary | Pairing key stored in the client's own storage, readable by the same user | A on Linux (no per-app isolation) |
| Keylog the master password | Wayland: partially mitigated by compositor isolation. X11: any client can keylog | A on X11, P on Wayland |
| Read the clipboard | Prefer autofill; auto-clear after 30 s. Windows and macOS: the copy is marked so clipboard history and cloud sync skip it. Linux: the desktop app sets KDE's password hint, which Klipper honours; other clipboard managers may keep a copied secret | P |
| Read the clipboard on a phone | Copied secrets expire (iOS `expirationDate`, Android clear after the chosen time), are marked local-only on iOS so Universal Clipboard does not send them, and sensitive on Android 13+ so the clipboard preview hides them | P |
| Screenshot, record or screen-share the desktop app | Windows: `WDA_EXCLUDEFROMCAPTURE` on the app and approval window. Linux and macOS: not yet. Same-user code could still read the window's pixels by other means (for example by injecting into the compositor) | P on Windows, A elsewhere |
| Screenshot or screen-record the phone app | Android sets `FLAG_SECURE`; iOS covers the window in the app switcher. iOS cannot block screenshots | P |
| Modify the browser extension or profile | Out of scope: same-user code owns the browser profile | A |
| Capture a phone passkey's PRF output | The desktop app or `vault` runs the phone passkey (QR code, Bluetooth, the phone maker's relay) and sends the 32-byte PRF output to `vaultd` with the password, so `vaultd` keeps its network sandbox. Same-user code that can see the password can see this output too; it opens only that slot, still with the password, and wrong guesses are rate limited as for any method | A |
| Answer a phone QR code from far away (relay or phishing over a screen share) | The hybrid transport requires Bluetooth proximity between phone and computer before the phone talks; the relay sees only encrypted traffic | M |
| Record the connection to the phone maker's relay for a future quantum computer | The tunnel to the relay (Google's `cable.ua5v.com`, Apple's `cable.auth.com`) is TLS 1.3 with X25519MLKEM768 only: `vault-hw` makes `vault-pqtls` the rustls process default before libwebauthn runs, so its attempt to install ring (classical, TLS 1.2) fails, and refuses the phone if another default got there first. Both relays accept it (ignored test `the_phone_tunnel_servers_speak_post_quantum_tls`). Inside the tunnel, caBLE's own Noise handshake with the phone is classical (P-256), as the protocol defines it | M |
| A program on a server reached with `ssh -A` uses a forwarded SSH key | Connections that announce forwarding (`session-bind@openssh.com`, OpenSSH 8.9+) always ask in the approval window, even for a key with confirmation off, and the window shows the server's host key fingerprint. Clients that do not send the message are not recognised | P |
| Take over the Apple or Google account that syncs the passkey | The phone factor never opens the vault alone: the password stays in the KEK | P |

### A4, root or kernel attacker

Out of scope for v1. Root can read `vaultd` memory while unlocked. The vault is safe only while locked and keys are zeroized. The TPM still rate-limits PIN guesses against the TPM slot.

### A5, file tamperer

| Threat | Mitigation | Status |
| --- | --- | --- |
| Feeds a crafted file or message to a parser (vault file in a sync folder, IPC frame, import file, QR picture) | Parsers bound sizes and parameters before using them, and are fuzzed with cargo-fuzz (`fuzz/`): one run per target in CI on every change to it and weekly for 5 minutes. A short fuzz run is not proof; the SSH agent, native-host and OpenPGP parsers are not fuzzed yet | P |
| Swap or replay individual records | Item AAD binds vault ID, item ID, item version, format version | M |
| Add, remove or edit keyslots | Header MAC under a key derived from the vault key, verified on every unlock | M |
| Set enormous KDF parameters (DoS) | Parameters bounded before Argon2id runs | M |
| Craft ciphertext valid under several keys (partitioning oracle) | Key commitment on every keyslot, the body and every item | M |
| Roll back the whole file to an older version | Generation counter inside the encrypted body; `vaultd` keeps the last seen generation in its state directory and warns on regression. A TPM NV counter is a later hardening option | P |
| Corrupt the file | Atomic write with directory fsync; commit tag separates "wrong factor" from "corrupt" | M |
| Feed an old or doctored synced copy (folder sync, docs/sync.md) | A synced copy is opened only under the vault key already held (header MAC) or with the user's own factor. Merging is monotone: an old copy cannot bring back deleted items or removed slots. A revoke cannot be undone by a copy under the old key: each vault records fingerprints of the keys it retired and refuses a copy under one of them, whatever epoch it claims (format.md 5.1) A copy of another vault is refused | M |
| Swap or withhold the synced copy so devices stop seeing each other's edits | Not prevented: the folder's owner controls delivery. Each device keeps its own file and merges again when the copy changes, so nothing is lost locally | Accepted |

### A7, cloud sync server, Cloudflare account, Docker host or join link

Cloud sync (docs/cloud-sync.md) keeps the encrypted vault file on a Worker in the user's own Cloudflare account, or in a Docker container on a computer of the user's own. Actors: whoever controls that account, the API token or the Docker host (including Cloudflare), a stranger on the internet or the home network, someone who sees a join link, and a fault in `vault-sync`, the one program that parses network input.

| Threat | Mitigation | Status |
| --- | --- | --- |
| A stranger downloads the vault file to guess the password offline | Reading needs a device token (256 bits); the server stores only its SHA-256 and answers a wrong token and an unknown mailbox alike. The mailbox id is random (128 bits) | M |
| The account holder or Cloudflare reads the stored file | Same as A1 with the file: everything is encrypted, Argon2id slows password guesses | P (as A1) |
| The server plants, edits or rolls back the file | Same as A5: header MAC, monotone merge, retired keys, generation check. The server is never trusted for content | M |
| The server withholds, delays or deletes the file | Not prevented. Each device keeps its own file and merges again later; nothing is lost locally | Accepted |
| Someone sees a join link | A link carries a one-time ticket valid 10 minutes, no key or password; using it adds a device that can download the encrypted file (as above) and shows in `vault cloud devices`, where it can be removed | P |
| The Cloudflare API token leaks | It can change or delete the Worker, so it could serve old copies (refused, A5) or keep copies (as above), not read the vault. The token is used only during setup and updates, never sent to the Worker, and kept in the vault only with `--keep-token`; the guide says to delete it after setup | P |
| The admin key leaks | It only creates mailboxes on the user's server (using up the free plan, or the Docker host's disk). It is in the encrypted vault settings; a Docker server also keeps it in its volume and prints it only on `docker compose exec vault-sync show`, not in the log | M |
| A lost device keeps syncing | `vault cloud remove` deletes its token on the server and closes its connection; its own copy is protected as in A1 | M |
| Network attacker between a device and the server | TLS 1.3 only, with the Mozilla root store (rustls with aws-lc-rs, webpki-roots); key exchange is the X25519MLKEM768 hybrid only, with no classical fallback, so a server that cannot do it is refused ("this server does not support post-quantum encryption"). Plain http only to 127.0.0.1 or localhost (local testing) | M |
| Someone on the home network pretends to be a Docker server | The server's own certificate authority is fetched from `/ca.pem` without TLS checks, but used only if its SHA-256 matches the fingerprint the user typed (from `show`) or the join link carries; then only that authority is trusted. A wrong fingerprint is refused. A user who copies the fingerprint from somewhere other than `show` loses this | M |
| Strangers on the home network flood or probe the Docker server | Only the TLS front (`vault-sync-front`) is published: TLS 1.3 and X25519MLKEM768 only, 512 connections, 64 per address, 20 s for the handshake and headers, 2 minutes idle and per request, bodies of at most 4 MiB plus 64 KiB; the oldest untrusted connection makes room. A connection is trusted only once the server accepted its device token, admin key or join ticket (the server marks that answer, and the front strips the mark), so sending a made-up Authorization header earns nothing; a live-update socket keeps its place while open and counts against the caps, at most 4 per device token and 16 connections in all. workerd listens on 127.0.0.1 inside the container. The image has no shell, runs as an ordinary user, and `compose.yaml` makes it read-only without capabilities | P |
| The Docker host is compromised | Same as the account holder: it holds only encrypted files, token hashes and the CA's private key, and can withhold or serve old copies (A5). It cannot read the vault | P (as A1) |
| A fault in `vault-sync` exploited through a malicious server or network | `vault-sync` holds no key and runs apart from `vaultd`. Its systemd units can write only the `cloud` folder and cannot see `vaultd`'s state (paired clients), so it cannot pair itself or edit the vault file; whatever it writes to the copy is checked like any synced copy. The system unit `vault-sync@LOGIN` runs as that person's own account `vault-LOGIN`, like `vaultd@`, which `PR_SET_DUMPABLE=0` keeps from being traced | P |
| Same-user malware reads `cloud/device.conf` | It gives download access to the encrypted file, which the same malware can read from disk anyway | A |
| A phone's cloud access is copied | On iPhone and iPad the token is a Keychain item readable only after the first unlock since restart, on this device only (a backup never moves it to another device), shared only with the app's AutoFill extension. On Android it is encrypted under an Android Keystore key in storage that is never backed up; the app can use that key without a fingerprint or an unlocked vault, so code running as the app could read it. With the token someone could download the encrypted file (as A1); remove the phone in Devices | P |
| The phone app parses the server's answers | `vault-mobile` does the network part itself in the app's process (no helper there), with the same `vault-cloud` code and file size cap; what it downloads is checked like any synced copy (A5) | P |
| The server learns when devices sync, their addresses and the padded file size | Inherent to any server | Accepted |

### A6, quantum adversary

The attacker copies the vault file today (for example from a sync folder or a backup) and waits for a quantum computer.

| What | Protection | Status |
| --- | --- | --- |
| Vault file, items, keyslots, recovery code, sync copies | Symmetric only, 256-bit keys: XChaCha20-Poly1305, HKDF-SHA256, HMAC-SHA256, Argon2id | M |
| FIDO2 slot | hmac-secret: the key's secret is symmetric and never in the file. CTAP's PIN protocol uses ECDH P-256 on the USB link, so a recorded USB trace could be opened later | M at rest; bus accepted (CTAP spec) |
| TPM slot, Linux and Windows (`VWTPM2`) | Sealed object, private part under the TPM's own AES key. The session salt uses the storage key's ECC or RSA, so a recorded TPM bus trace could be opened later (discrete TPMs only; firmware TPMs have no bus) | M at rest; bus accepted |
| Mac Secure Enclave slot (`VMSEP1`) | ECIES with P-256 (the only curve the Secure Enclave has) under AES-256-GCM. The file holds the one-time public key but not the enclave key's public key, and both are needed to recompute the shared secret, so the file alone is not enough even for a quantum computer; an attacker with the Mac too needs the enclave to cooperate. Breaking it leaves only the password, like any device slot | M at rest (relies on the enclave public key staying off the file) |
| Windows TPM slot made by earlier versions (`VWTPM1`) | RSA-2048 wrap with the public key in the file. No longer unlocks and can no longer be made; an old slot stays in the file (so sync does not lose it), is listed as "Old Windows Hello slot, no longer used" in `vault slots`, the desktop app and the phone apps, and can be removed. The password and other slots still open the vault | Removed |
| OpenPGP keys | Post-quantum by default: `vault pgp new` and the desktop app make ML-DSA-65 + Ed25519, ML-KEM-768 + X25519 keys (RFC 9980). Classic keys (`--classic`, or **Classic (not quantum-safe)** in the app, for recipients whose software can't use PQ keys yet), imported classic keys, and messages encrypted to them are not post-quantum; they are labelled "Not quantum-safe" | M by default; classic accepted on request |
| SSH keys | Ed25519, ECDSA P-256 signatures. A signature cannot be harvested; a quantum attacker with your public key could later forge logins. Key exchange is the ssh client's (OpenSSH 10 uses ML-KEM hybrid by default). Labelled "Not quantum-safe" wherever they are listed | Accepted until OpenSSH has a post-quantum key type |
| Pairing, browser host, IPC | Random tokens over local sockets, no public keys | M |
| Cloud sync (docs/cloud-sync.md), desktop and phones | Ciphertext and random tokens over TLS 1.3 whose only key exchange is the X25519MLKEM768 hybrid (X25519 plus ML-KEM-768; rustls with aws-lc-rs, `vault-cloud/src/tls.rs`). Every connection uses it: the Cloudflare API, the Worker's HTTPS calls and WebSocket, and own servers; the phone apps sync through the same code. A server without it is refused, never downgraded to classical, so a recorded session needs ML-KEM-768 and X25519 both broken. Cloudflare's edge has it (checked by an ignored test, `cloudflare_speaks_post_quantum_tls`); every vault-server version has it, and its next release refuses classical clients too; the Docker server has it from this change through its own TLS front (`crates/vault-sync-front`), which also refuses classical clients (CI checks both). Server certificates are still ECDSA P-256 (Cloudflare's, or the own authority's): authentication cannot be harvested, only attacked live by someone who already has a quantum computer | M |
| Shared collections (docs/sharing.md) | Collection key wrapped per member with X-Wing (ML-KEM-768 + X25519); member list signed with ML-DSA-65 + Ed25519, both halves required. Breaking one of the two algorithms is not enough | M |
| Release downloads | `SHA256SUMS.txt` is signed with a hybrid ML-DSA-65 + Ed25519 release key (`SHA256SUMS.txt.sig`, context `secret-vault/release/v1`, the sharing identity's signature construction with release-only key labels, so a release seed is never a sharing identity); `vault verify-release` checks both halves with the public key built into the program, then each file's SHA-256. It covers the Android APK, whose own signature has to stay Android's classical EC/RSA scheme. GitHub build attestations remain as a second, classical check. A release made before the owner set the key, or with RELEASE_SIGNING_SEED unset, has no signature; the seed is a secret of the protected `release` environment (main and v* tags only) and reaches only the signing step; a stolen seed lets an attacker sign until a new key ships in a new release | M |
| Device enrollment, phone pairing | Not built. Must use hybrid PQ when built: X-Wing for key transport, ML-DSA-65 + Ed25519 for signatures (brief section 11) | Open |
| X-Wing box and signing contexts (design README B1, B2), shared by the designed features | One X-Wing (ML-KEM-768 + X25519) encapsulation per box; HKDF-SHA256 salted with the ciphertext hash, bound to a per-feature label and the recipient's ids; commitment AEAD (format.md 4.4). Signatures only for an allow-list of contexts (`identity::SignContext`), never the member-list context; both halves required. Built in `vault-core` (`xbox.rs`, `identity.rs`), not yet used by a feature | M (building block) |
| Split recovery shares ([recovery-split.md](design/recovery-split.md)) | Shamir over GF(256), information-theoretic; shares travel in X-Wing boxes signed ML-DSA-65 + Ed25519 | Designed |
| Emergency access package and copy ([emergency-access.md](design/emergency-access.md)) | Copy key sealed under HKDF(X-Wing secret ‖ server-held 256-bit release secret); copy symmetric; both signed hybrid | Designed |
| Device keys, registry, revocation ([device-management.md](design/device-management.md)) | ML-DSA-65 + Ed25519 signatures, X-Wing device keys. Built: key derivation with their own prefixes and fingerprint labels, standby keys limited to panic signals and locked-time notes, sealed seed files under the vault key (and hardware where present) (`vault-core::device`, format.md 8.2); `vaultd` makes them at first unlock, keeps the device key only while unlocked and re-seals it after a key rotation. The TPM seal has no PIN or PCR policy, so it stops copies of the files from opening elsewhere but not a program running as `vaultd`'s user on the same machine; Macs use file permissions only for now. The registry is built: each device publishes its own record signed with its device key, readers refuse records that do not verify or are filed under another id (`vault-core::registry`, `vault devices`). Someone with the vault key can still put back an older record a device once signed; `key_epoch` only grows, and later consumers of `standby_pub` (panic signals) must pin the highest epoch they have seen. Revocation built (`vault-core::revocation`, `vaultd` `DeviceRevoke`): records signed by the revoker's device key and verified against the signer's own registry record; every device computes the same state (4.5); see the rows on a lost device and on disputes below | M (keys, registry, revocation records and state) |
| Panic lock signals ([panic-lock.md](design/panic-lock.md)) | Hybrid signatures only; nothing secret | Designed |
| Activity log ([activity-log.md](design/activity-log.md)) | Inside the vault (symmetric); segments signed hybrid. Built: entries, hash chain, segments signed with the device key, chain and gap verification, locked-time notes signed with the standby key (`vault-core::actlog`, format.md 8.5, fuzzed). Written by `vaultd` (unlock, lock, item reads, fills, exports, unlock-method changes) with a `log-head` rollback check; no encrypted local mirror, locked-time notes, pruning or other-device keys yet | M (format, own-device logging); rest Designed |
| Travel collections ([travel-mode.md](design/travel-mode.md)) | Keys wrapped to device X-Wing keys; lists signed hybrid | Designed |
| Sealed items ([item-reauth.md](design/item-reauth.md)) | FIDO2 hmac-secret (symmetric) + HKDF + AEAD; CTAP bus ECDH as for the FIDO2 slot | Designed |
| Secure send links ([secure-send.md](design/secure-send.md)) | Random 256-bit key in the URL fragment, no public-key step; only as safe as the channel that carries the link | Designed |
| Breach filter, release rebuilds ([vault-health.md](design/vault-health.md), [reproducible-builds.md](design/reproducible-builds.md)) | Files listed in the hybrid-signed SHA256SUMS.txt (ML-DSA-65 + Ed25519); SHA-256 | Designed |

### A8, members of a shared collection

Family sharing (docs/sharing.md) adds people who are trusted with some items
and not others. Actors: a member (or a member's compromised device), a person
who has been removed, someone who swaps a sharing card on its way, and the
owner's sync server, as in A7.

| Threat | Mitigation | Status |
| --- | --- | --- |
| A member reads items in the person's own vault | Their identity opens only `RecipientHybrid` slots in collection files. A person's own vault never has such a slot, and items moved into a collection are the only ones written there | M |
| A member adds a person, or puts their own keys in as owner | The member list is signed by the owner and must name exactly the header's slots; each reader pinned the owner's fingerprint when joining. A list a member signs names the wrong owner and is refused | M |
| A member breaks the collection for everyone (junk slot, bad list, deleting items) | A bad file is refused, not trusted, and each device keeps its last good copy; deleted items stay in the trash 30 days. A determined member can still keep the collection from syncing, so the owner removes them | P |
| Someone swaps a sharing card or invite link on its way | The safety code is the fingerprint of the keys actually used. The guide has both people read theirs aloud, in person or on a call, before anything goes in; a swapped card shows a different code. People who skip the check are not protected | P (needs the voice check) |
| A removed member keeps reading | The key is rotated and every item re-encrypted; the old key is retired, so a copy under it is refused. The owner's app deletes every server access that is not a current member's. They keep whatever they had already synced | M for new data; accepted for old |
| A member copies the collection key or items out of the app | Anyone who can read an item can copy it. Not preventable by design | Accepted |
| A member's device is stolen | Same as A1 for that person's own vault: the sharing identity is inside it, so the thief needs that person's master password or unlock method | M (as A1) |
| The owner's sync server or its host | As A7: it holds only encrypted files and token hashes. It also learns how many people use each collection and when | P (as A7) |
| One member's sharing identity is used for a long time | One identity per person, kept in their own vault. There is no rotation yet; leaving and re-joining with a new identity is the workaround | Open |

### A9, websites' passkeys

Passkeys kept in the vault for websites (docs/passkeys.md). Design only: the
signing and relying-party code exists, nothing stores or offers a passkey yet.
Status shows what the design requires.

| Threat | Mitigation | Status |
| --- | --- | --- |
| A website asks for another website's passkey | `vaultd` accepts a relying party only if it is the browser-reported origin's host or a parent below the public suffix, over `https` | M in `vault_core::passkey`; not wired up |
| Page script forges a request or its origin | The page script only relays. Origin comes from browser `sender` data; `vaultd` builds `clientDataJSON` | Required |
| A script uses a passkey without the user | `vaultd`'s own window names website, account and asking program before every creation and signature; the browser's token alone can do neither | Required |
| A site that forbids passkeys in a frame gets them back through the extension | The extension honours Permissions-Policy outside the page; cross-origin frames are not served | Required |
| The vault claims to have verified the user when they only clicked | The verified flag is set only after the master password or a platform check | Required |
| Same-user malware asks `vaultd` for signatures | As A3: it must be paired and still pass the window, which shows the website. A user who approves without reading is not protected | P |
| The vault is stolen or its password known | As A1: every passkey in it can be used, with no second factor. The key never leaves `vaultd` for a client | A |
| The extension's access to all websites is abused | Off until the user turns it on; the script touches only `navigator.credentials` | Required |

### Designed features (docs/design)

Threats that the designs in [docs/design/](design/README.md) address. Each
design has its own full table; these rows point at them. Status becomes M, P
or A when the feature is built and tested.

| Threat | Mitigation (design) | Status |
| --- | --- | --- |
| A10: one share holder, or fewer than k together, learn the recovery secret | Shamir k-of-n shares reveal nothing below k ([recovery-split.md](design/recovery-split.md)) | Designed |
| A10: k holders collude, or someone talks holders into releasing shares | Trust the owner gives; safety-code check of each request; release logged ([recovery-split.md](design/recovery-split.md)) | Designed (accepted residual) |
| A10: an emergency contact gets in without waiting | Release secret held by the owner's server, released after a 30-day minimum wait unless refused ([emergency-access.md](design/emergency-access.md)) | Designed |
| A10: an emergency contact writes to the vault, uses the cloud server or signs as the owner | Receives only an encrypted copy of items, never a key, slot secret, token, admin key or identity seed ([emergency-access.md](design/emergency-access.md) section 3) | Designed |
| A7 + A10: server and emergency contact collude to skip the wait | Not preventable while the server keeps time; the server alone still cannot read ([emergency-access.md](design/emergency-access.md) section 2) | Designed (accepted residual) |
| A1: a found emergency sheet | Code alone needs the vault file too; sheet made in memory, print caveats shown ([emergency-sheet.md](design/emergency-sheet.md)) | Designed |
| A11: examiner reads chosen collections on an unlocked device | Travel collections wrapped to device keys; the device's slot removed and key rotated; device key replaced ([travel-mode.md](design/travel-mode.md)) | Designed |
| A11: older copies of the vault hold items from before they were moved | Snapshots purged; sync-service history outside the app's reach ([travel-mode.md](design/travel-mode.md) 5.1) | Designed (partial) |
| A3/A11: someone at an unlocked computer reads a high-value item | Ask-again policy; sealed items need a security key ([item-reauth.md](design/item-reauth.md)) | Designed |
| A1 with an older copy reads an item from before it was sealed | Snapshots and conflict copies purged; remaining copies listed; the person is asked to change the secret ([item-reauth.md](design/item-reauth.md) 5.1) | Designed (partial: backups and sync history) |
| A4: memory dump of an unlocked vaultd reads sealed items | Sealed fields need the FIDO2 key ([item-reauth.md](design/item-reauth.md)) | Designed |
| A11: a device is taken while unlocked | Signed panic lock from any other device, replay-protected ([panic-lock.md](design/panic-lock.md)) | Designed (offline devices not reached) |
| A11 with the password: revokes every other device so their panics are ignored | Locks always obeyed unless settled-revoked; signals never change trust while locked; revoking needs a second factor (`vaultd` refuses the password alone, and wrong factors count towards the unlock rate limit); a device named by a live revocation writes a dispute record instead and rotates nothing; a settled-revoked device cannot revoke, and its later records are ignored; mutual revocations become disputes, which a device holding the password and a second factor resolves (`vault devices resolve`) ([device-management.md](design/device-management.md) 4.5, [panic-lock.md](design/panic-lock.md) 5.2) | M (second factor, contest check, disputes, resolving; tested end to end); Designed (panics, safety-code path). Someone with password and second factor is the owner as far as the vault can tell, so two such people can revoke and resolve against each other without end (a decision is never final, design 4.5). Epochs are bounded (2^32-1) and a revoke of D ignores D's own records when choosing its epoch; a record at the bound filed by another device that is not revoked blocks new epochs until that device is revoked too. Anyone with the vault key can register new device ids (trust on first use) whose decisions count, e.g. a decision keeping D after B revoked it: shown as kept, and B's revoke still finishes; closing this needs the format change in device-management.md 3.3 |
| Stolen standby key blocks its issuer's future panics with a huge counter | Counters per key, kind and key epoch, at most 1,024 ahead per signal ([panic-lock.md](design/panic-lock.md) 3.1); the rule and the signal format are built in `vault-core::signal` and tested, receiving is not yet built | M (format and rule); delivery Designed |
| A11: unhides a travelling device, or enrols a new device to get travel keys | Only a restore by a different unhidden travel device clears hiding; travel devices need a safety-code approval; no automatic slots ([travel-mode.md](design/travel-mode.md) 3.2, 4.6) | Designed |
| A client tampers with or hides vault-internal records (activity log) through `vaultd` | System records (item schema 4) are never decoded as items; `GetItem`, `PutItem`, `DeleteItem`, `RestoreItem`, `PurgeItem` and `MoveItem` on one fail; merges and revokes keep them byte for byte (format.md 5; tested end to end). Any paired device, or a member of a shared collection for that collection, can add such records and nothing removes them yet; they stay where they were written. A way to purge records that fail verification is needed before the activity log ships | M (storage); log itself Designed |
| A5/A7/A3: misuse goes unnoticed or history is edited | Per-device hash-chained, signed, synced activity log ([activity-log.md](design/activity-log.md)) | Designed (evidence, not prevention) |
| A1: local log files reveal which items were read | Crash mirror encrypted under a vault-derived key; locked-time notes hold no item ids ([activity-log.md](design/activity-log.md) 3.4) | Designed |
| A1: a stolen powered-off device's standby key signs a revocation or registry record | The standby key can only sign panic signals (a signal frame of kind 1 that names the standby key) and locked-time log notes; verifiers refuse anything else under it, including travel restores and revocation notices; device keys never sign what only a sharing identity signs; a sealed seed file is opened only with the hardware protection the device expects, not what the file claims (`vault-core::device`, tested) | M |
| A5/A3: someone holding the vault key files a device record again, or one that lists another device's slots or server id | Known gap, partly closed: records are self-signed and trust on first use, with no vault id and no chain inside. Each reader keeps the highest epoch it saw per device id and shows a warning for an older record or another key at the same epoch; epochs above 2^32-1 are refused; a revoke only deletes what no other record also lists. Someone with the vault key can still publish a new record under a fresh id, or one with a higher epoch, and a device that never saw the old one cannot tell. Closing it needs the vault id (and a previous-record hash) inside the signed record: a format decision for the owner ([device-management.md](design/device-management.md) 3.3) | M (reader checks); Designed (vault id in the record) |
| A1: a lost device keeps keys it knew | Revoke device ([device-management.md](design/device-management.md) 4.2, `vault devices revoke`): removes its server access and every access to the vault's own mailbox that no registry record of a device that is not revoked claims (it may have made more; a device on an older version may need to join again), replaces the person's shared collection accesses (owned collections: every access that is no member's goes), rotates the vault key (its copies are refused as retired), re-keys owned shared collections, replaces the admin key when the Cloudflare token is kept, marks items exposed | M (tested end to end except the server calls, which have no test server here). Not built: replacing the sharing identity, so the device can still open any shared collection copy it obtains (a hostile server, or another member's leak); in a collection someone else owns it may have made accesses under another member's name before the revoke. With folder sync nothing removes its access to the folder: if it knows the password it opens the new copy, unless the person keeps a new password slot instead; for a lost device the report says to change the password, which the revoke does not do itself. The revoke note stays until the admin key is replaced |
| A7: secure-send links read by the server or used up by link-preview bots | Key only in the URL fragment; opening needs a proof from the key and a click ([secure-send.md](design/secure-send.md)) | Designed |
| A7: secure-send recipient page altered by a hostile server | Not preventable by the sender; the Worker is the owner's own, and CSP/SRI stop third-party code, not the server itself ([secure-send.md](design/secure-send.md) 6) | Accepted |
| Someone with a send link but not its passphrase destroys it by failing | Wrong proofs rate-limited, never delete ([secure-send.md](design/secure-send.md) 4.2) | Designed |
| Network observers learn which passwords are checked for breaches | `vault health --online` removed: nothing about passwords is sent; the analysis runs in `vaultd` and clients get ids and titles only (built). The strength check leaves working copies of passwords in `vaultd` memory until it is reused; it judges only the first 32 characters. Offline breach filter ([vault-health.md](design/vault-health.md)) still to come | M (no network check); filter Designed |
| Local accounts learn checked passwords from filter page reads; a mirror serves an older filter | File 0600 for `vaultd`, whole-block reads with decoys, cache dropped; older filters refused ([vault-health.md](design/vault-health.md) 5) | Designed |
| Compromised build machine ships a modified binary | Reproducible Linux builds checked against the signed SHA256SUMS.txt ([reproducible-builds.md](design/reproducible-builds.md)): CI builds the `.deb` and `.tar.gz` twice and fails on any difference, `BUILDINFO.txt` and `contrib/release/verify-reproducible.sh` let anyone rebuild. Both CI builds use the same runner image on the same day, so a compromised runner is caught only by an outside rebuild; no pinned container yet | M (Linux); container, other systems Designed |

## 6. Memory and process hygiene

- All secret types use `zeroize` / `secrecy` wrappers that do not implement `Debug`, `Clone` or `Serialize` except where explicitly needed. Enforced by wrapper types, not review alone.
- All daemon memory `mlockall`ed when `RLIMIT_MEMLOCK` allows (the shipped units set it); `RLIMIT_CORE=0`; `PR_SET_DUMPABLE=0`.
- Every client program hardens itself at start through `vault_ipc::harden::harden_client`: `RLIMIT_CORE=0` (Unix), `PT_DENY_ATTACH` (macOS release builds), no Windows Error Reporting dumps and a restricted process ACL (Windows); on Linux its memory is locked when `RLIMIT_MEMLOCK` is unlimited. Clients are not made non-dumpable, so vaultd can identify them. A failure is reported once and the program goes on.
- Keys, decrypted items and vault bodies, and IPC and browser-helper buffers are `vault_secmem::SecretVec`: their own pages, locked (`mlock`, `VirtualLock`; keys in `memfd_secret` on Linux where available), wiped and unlocked on drop. A failed lock is never fatal.
- Plaintext is never encoded into a growing buffer: postcard and JSON encodings of secrets are sized first and written once.
- Keys are zeroized on lock, suspend and screen lock (logind D-Bus signals; session and power notifications on Windows; on macOS `com.apple.screenIsLocked`, IOKit sleep notifications and a two-second Quartz session check that also catches fast user switching), idle timeout and SIGTERM. Exception: with quick unlock on (Windows, macOS, Linux; opt-in), a lock within its window keeps the vault key parked (format.md 4.6) until the window ends, three Windows Hello checks fail, `vault lock --full`, or the daemon stops.

## 7. Explicitly out of scope for v1

- Root or kernel compromise, firmware attacks, evil-maid attacks on a running unlocked machine.
- Same-user malware on X11.
- Side channels (power, EM, cache timing) beyond using constant-time crates.
- Face unlock, phone companion app, Secret Service. Each gets a section here before it is built. Passkey storage is covered under A9, shared collections under A8. Folder sync (docs/sync.md) is covered under A5; cloud sync (docs/cloud-sync.md) under A5 and A7; phone passkeys under A3.

## 8. Open items

- Verify `tss-esapi` session encryption API and clipboard hint conventions (brief section 9 and 12).
- Decide whether the rollback counter moves into TPM NV storage once the TPM slot exists.
