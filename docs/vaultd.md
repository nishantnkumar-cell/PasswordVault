# vaultd and vault-cli

`vaultd` owns the vault file, holds keys only while unlocked, talks to FIDO2 keys and the TPM, and serves clients over a Unix socket. `vault` is the command-line client.

## Build and run (Linux)

```sh
sudo apt-get install libtss2-dev libudev-dev libhidapi-dev libdbus-1-dev pkg-config   # Debian/Ubuntu
cargo install --path crates/vaultd && cargo install --path crates/vault-cli
cargo install --path crates/vault-gui    # the desktop app and vault-prompt, the pairing window
vaultd &                      # or: contrib/systemd/vaultd.service as a user service
vault init                    # master password; prints the recovery code once
vault add --generate
vault ls
vault add-slot fido2 --uv     # security key with PIN
vault add-slot tpm --pin --pcr7
```

Build without hardware support with `cargo build -p vaultd --no-default-features`.

## macOS

`cargo build --release` needs only Apple's command line tools. `contrib/macos/package.sh VERSION` wraps the programs in `Secret Vault.app` (signed ad hoc) and makes two packages from it:

- `SecretVault-<version>-macos.pkg` (`pkgbuild` + `productbuild`, package id `dev.passwordvault.pkg`): the app in `/Applications` (not relocatable), links in `/usr/local/bin`, and the shared launch agent `contrib/macos/pkg/dev.passwordvault.vaultd.plist` in `/Library/LaunchAgents`, which starts vaultd in each account's Aqua session and logs to that account's `~/Library/Logs/vaultd.log`. `preinstall` refuses a downgrade and boots out vaultd for every signed-in account; `postinstall` makes the links, removes an `install.sh` copy (and rewrites that account's native-messaging manifests to the new path), and bootstraps the agent for every signed-in account. `Contents/Resources/uninstall.sh` (run with sudo) undoes it and `pkgutil --forget`s the receipt; vault data stays.
- `secret-vault-<version>-macos-<arch>.tar.gz` with `install.sh` and the per-user launch agent `contrib/macos/dev.passwordvault.vaultd.plist` (`LimitLoadToSessionType` Aqua, core dumps off, restart on failure, log in `~/Library/Logs/vaultd.log`), installing into `~/Applications` and `~/.local/bin`. It refuses to run over a `.pkg` install.

CI builds both targets, joins them with `contrib/macos/universal.sh` (`lipo`) and packages with `BIN_DIR=target/universal ARCH=universal`; the job installs the `.pkg` on the runner, checks it, upgrades in place and uninstalls. Signing with a Developer ID and notarizing: [macos-signing.md](macos-signing.md). User steps: [user-guide/13-macos.md](user-guide/13-macos.md).

- **Peer check:** `getpeereid` for the UID and `LOCAL_PEERPID` for the PID shown in the approval window (Linux uses `SO_PEERCRED` for the UID, and on kernel 6.5 or later `SO_PEERPIDFD` for the PID: the pidfd is held for the whole connection, so the PID cannot be reused by another process and the program path is read for the real peer). The window names the program through `proc_pidpath` and its command line through `ps`.
- **Hardening:** `RLIMIT_CORE` 0 and `ptrace(PT_DENY_ATTACH)`. (Windows: [windows.md, Memory protection](windows.md#memory-protection).) There is no `mlockall` on macOS; swap is always encrypted with a key the kernel holds.
- **Quick unlock:** `vault_hw::touchid` asks LocalAuthentication with `LAPolicyDeviceOwnerAuthentication` (Touch ID, Apple Watch, or the login password), in the same `Presence` role as Windows Hello: it releases the parked vault key and never opens a vault alone. It needs vaultd in the user's GUI session; from an SSH login it fails with `LAErrorNotInteractive`.
- **FIDO2:** direct USB HID through `ctap-hid-fido2`, as on Linux; FIDO usage-page devices need no TCC permission.
- **Not done:** Secure Enclave slots (they need a signed app with a keychain entitlement, and the Secure Enclave only does P-256, so they need the same post-quantum care as Windows TPM slots), and locking on screen lock or sleep.

## Paths

| What | Default |
| --- | --- |
| Vault file | `$XDG_DATA_HOME/vault/vault.svault` (macOS without XDG variables: `~/Library/Application Support/vault/`, with state in `state/` under it, sockets included) |
| Daemon state (generation counters, client token hashes, lock) | `$XDG_STATE_HOME/vault/` (0700) |
| Socket | `$XDG_RUNTIME_DIR/vault/vaultd.sock` (0600, directory 0700) |
| ssh-agent socket | `$XDG_RUNTIME_DIR/vault/ssh-agent.sock` (0600), see [`ssh.md`](ssh.md) |
| Client token | `$XDG_CONFIG_HOME/vault/token` (0600) |

## Protocol

`crates/vault-ipc`: each frame is a u32 little-endian length (max 16 MiB) and a postcard body. A client sends `Envelope { token, request }` and gets one `Response`.

- The server checks the peer's UID (`SO_PEERCRED` on Linux, `getpeereid` on macOS; on Windows the user of the pipe client's process token) on the accepting thread, before it starts a thread for the connection, and answers every other user with "this vault belongs to another user". The daemon of the system unit serves only the UID named by `--owner-user`, so a person can reach only their own vault (one instance, socket and vault folder per person, below).
- At most 64 connections are served at once per socket (the ssh-agent socket has its own 64), and at most 4 refusals are answered at once; past either, new connections are closed straight away, and vaultd says once in its log that the limit was reached. A connection with no request for 10 minutes is closed, as is one that does not read a response within 60 s; a refused one gets 10 s. On Windows, where a named pipe has no timeouts, a watchdog thread per connection cancels the overdue read or write (`CancelSynchronousIo`). A frame over 16 MiB is answered with "frame too large" and the connection closed, before any of it is read.
- At start vaultd refuses a socket folder that is a symbolic link before it creates or changes anything (remove the link, or give `--socket` a path in a real folder), sets the folder's mode through a descriptor opened with `O_NOFOLLOW` (`fchmod`), so the target of a link is never changed, and then checks that the socket and its folder belong to its own user, are not symbolic links, and have exactly the modes below. Otherwise it refuses to run.
- **Why the system unit's socket is 0666.** A daemon serving its own user uses 0600 in a 0700 folder. The system unit's daemon runs as `vault-<login>` and owns the socket, so 0600 would lock out the very person it serves, and without privileges it can neither give the socket to that person nor to a group of theirs. So the socket is 0666 in a 0755 folder (`/run/vault/<login>/`, which only that daemon can write), and the gate is the peer check: every connection's UID is compared, on the accepting thread, with the one UID given by `--owner-user`, and anyone else gets only "this vault belongs to another user". Each person has their own instance, account, socket and vault folder, so a UID can reach only its own vault.
- `Status`, `Init` and `Pair` need no token, nor does `SetSync` while no vault exists (a new device joining a synced vault, docs/sync.md). `Pair` returns a 32-byte token; the daemon stores only its SHA-256. It is granted either by proving an unlock method (`method: Some`, which also unlocks) or, with `method: None`, by the user in an approval window the daemon opens itself (below).

## Pairing by approval

A client asks with no factor. vaultd runs `vault-prompt` (found next to `vaultd`, or at `VAULT_PROMPT` when that is an absolute path to a file owned by you or root and not writable by others), which shows the name the client gave, what it would be allowed to do, and the program that connected (`/proc/<pid>/exe` from the socket's peer credentials, or the pipe client's image path on Windows). Deny has the focus, Escape denies and the window denies by itself after a minute. The client cannot answer: it only learns the outcome.

- One prompt at a time; a second request is refused while one is open.
- After a decline or a timeout, new requests are refused for 10 seconds, so a client cannot keep the window popping up.
- The program path is informational: on Linux before kernel 6.5 the PID could be reused between connecting and the lookup (6.5 and later hold a pidfd, so it cannot), and a same-user program can always pose as another one.
- `--no-prompt` turns it off, and a daemon running as its own system user (`vaultd@.service`) never shows it, since it has no desktop: pairing there needs an unlock method.

The same window confirms each card the browser asks to fill (docs/browser.md, Cards and addresses), with the same one-at-a-time rule and cooldown.

`vault pair` and `vault-native-host --pair` use the prompt unless given a method (`--password`, `--fido2`, `--tpm`, `--recovery`; the host takes `--password`). The browser extension's Connect button and the desktop app's "Ask for approval" use it too.
- Tokens have a scope. `Full` is for the CLI. `Autofill` is for the browser's native host: it may unlock, lock, look up logins by origin, fetch one login or TOTP code only if that login may be filled on the given origin, list cards and identities and fetch one for an `https` page (a card only after the user confirms in vaultd's window), and generate passwords. It cannot list, export, edit or manage slots.

## Behaviour

- **Unlock** tries every enrolled slot of the requested kind. After 3 failures, each further failure doubles a wait (2 s up to 5 min) before the next attempt is accepted.
- **Auto-lock** after `--idle-secs` (default 900) without an authenticated request, and on SIGTERM, SIGINT or SIGHUP.
- **Rollback.** After every unlock and write the daemon records `(vault_id, generation)`. If an unlocked file's generation is lower, `status` warns and every write is refused.
- **Sync.** `SetSync { path }` turns folder sync on or off; the path is kept in the state directory with a random device ID. While unlocked the daemon merges the synced copy when it changes and writes it after every save. `SyncNow` merges at once. `Status` reports the path, the last merge, any problem and the conflict copies it merged. See docs/sync.md.
- **New slots** are test-unlocked from the file on disk before the command reports success. TPM slots are also unsealed once before enrollment.
- **Quick unlock on Linux:** `vaultd/src/polkit.rs` supplies the `Presence` check: `CheckAuthorization` for the action `dev.passwordvault.quick-unlock` with the requesting client process as the subject (`unix-process`: PID from the connection's pidfd, start time, owner UID), so the polkit agent of that process's session asks for the login password (PAM, so fprintd or Howdy where configured). The policy (`contrib/polkit/`) is `auth_self` for active local sessions, `no` otherwise, with no `_keep`, so each check is fresh. Before asking, vaultd checks without interaction and goes on only if polkit wants a challenge: a local rule that answers `yes` makes quick unlock refuse instead of skipping the check. A vaultd running as `vault-<login>` asks about another user's process, which polkit allows only to accounts named in the action's `org.freedesktop.policykit.owner` annotation; `vault-setup-user` writes that list. Details are never passed (polkit refuses them from untrusted callers), so the dialog's text is the policy's. Turning quick unlock on (`SetQuickUnlock`) and using it both run the check outside the daemon lock, with the client's PID; a dialog left open times out after 120 s and is cancelled.
- **Quick unlock** (Windows). `SetQuickUnlock { hours }` (1 to 24, 0 is off; asks for Windows Hello to turn on) is kept in the state directory. On any lock within `hours` of the last full unlock the daemon keeps the vault key parked in memory (format.md 4.6); `Unlock { method: Hello }` reopens it after Windows Hello verifies the user. Three failed checks, the window ending, `LockFully` or a daemon restart forget it. `Hello` is refused for `Pair` and anything else that proves a factor. `Status` reports the setting and, while locked, until when quick unlock is available.
- **TPM.** On Windows, see docs/windows.md: sealed under Windows' storage key through TPM Base Services, as on Linux; old RSA-wrapped `VWTPM1` slots no longer unlock. On Linux: sealed under a transient ECC P-256 storage key; every seal and unseal runs in a session salted to that key with parameter encryption. With a PIN the object is subject to the TPM's dictionary-attack lockout. With `--pcr7`, a change to Secure Boot state makes the slot unusable until it is re-enrolled; use another slot to unlock and re-add it.
- **Hardening.** `RLIMIT_CORE=0` and `PR_SET_DUMPABLE=0` at start. Secrets in the protocol and the item model are zeroized on drop.

## Secret Service (Linux)

With `--secret-service` (not on by default), vaultd takes `org.freedesktop.secrets` on the
session bus and serves the freedesktop Secret Service API:

- One collection, `/org/freedesktop/secrets/collection/vault` ("Vault"),
  also `/org/freedesktop/secrets/aliases/default`. `CreateCollection` with
  alias `default` returns it; other collections are refused.
- Sessions: `plain` and `dh-ietf1024-sha256-aes128-cbc-pkcs7`. A session is
  usable only by the bus connection that opened it and closes when that
  connection goes away.
- Only items created through the API are visible: logins with a custom
  field named `Secret Service` (content type) and `ss:<attribute>` fields.
  Non-UTF-8 secrets are stored base64 with a `Secret Service encoding`
  field. No item schema change, so older vaultd versions read these items.
- Each caller's executable (from `GetConnectionUnixProcessID`) must be
  allowed in vault-prompt (`--secret-service [--command LINE] [--program
  PATH]`) before it can list items or read, write or delete them. Allowed
  programs are kept in memory until vaultd exits; a decline holds for 60 s.
- Each item records the program that saved it in a `Secret Service program`
  field. A program lists, reads, changes and deletes only the items it saved
  and the ones with no such field (made earlier, or imported from another
  keyring). Another approved program cannot see or overwrite them. This is
  still keyed by executable path, so every script run by one interpreter
  shares its items.
  Callers whose bus UID differs from the owner are refused. As the brief
  says, the sender's identity is advisory against same-user programs.
- Locked vault: `SearchItems` returns nothing, item access fails with
  `IsLocked`, `Unlock` returns a prompt whose `Prompt()` starts the desktop
  app (`VAULT_GUI`, else `vault-gui` next to vaultd) and completes when the
  vault is unlocked by any means, within 5 minutes. `Lock` locks the vault.
- Secret Service calls don't reset the idle timer.
- Approvals are kept in the daemon (not on disk). `AppApprovals` lists them
  (program and time) and `RevokeAppApproval { program }` removes one, or all
  with `None`; both need a full client (`vault apps`, `vault apps revoke`,
  the desktop app's App passwords page).
- `ImportAppPasswords` (full client, vault unlocked) connects to the session
  bus as a client, refuses if vaultd itself owns `org.freedesktop.secrets`,
  opens a DH session (plain if refused), unlocks locked collections through
  the other service's own prompt (5 minutes, else skipped), reads every
  collection but `session` with `GetSecrets`, and adds each item as an app
  password unless one with the same label and attributes exists. It runs
  without the daemon lock held while the other service prompts.
- Not served when another process owns the name, or when vaultd runs as a
  separate system user (no session bus).

## Running as a separate system user

`contrib/systemd/vaultd@.service` runs the daemon as its own account for each person, `vault-yourname` (`User=vault-%i`), one instance per person (`vaultd@yourname`), with the vault in `/var/lib/vault/yourname/` and the socket at `/run/vault/yourname/vaultd.sock`. The socket is world-connectable, and the daemon accepts only the UID named by `--owner-user`. Separate accounts mean one person's daemon, if it were ever compromised, cannot ptrace another's or read their vault folder (all 0700). Every account is in the group `vault` (FIDO2 hidraw nodes, `contrib/udev/70-vault-fido.rules`) and `tss` (`/dev/tpmrm0`). `contrib/linux/vault-setup-user` (installed as `/usr/sbin/vault-setup-user` by the .deb and Arch packages, `/usr/local/sbin` by `get.sh`) makes the account, fixes ownership, writes the polkit policy and enables the instance: `enable LOGIN`, `disable LOGIN`, `list`, `refresh` (after an install or upgrade: instances from versions before 0.2.0-beta.3, which all ran as one shared `vault` user, get their own account and folder ownership, and running instances restart), `stop-all` (before removal). Without a `tss` group it adds a drop-in that leaves it out. Clients need no `VAULT_SOCKET`: on Linux `vault_ipc::local::client_endpoint` uses `/run/vault/<login>/vaultd.sock` when `VAULT_SOCKET` is unset and no per-user daemon socket exists (only root can create folders in `/run/vault`).

`contrib/udev/70-vault-fido.rules` gives the `vault` group access to FIDO2 keys (it relies on systemd's `ID_FIDO_TOKEN` tagging), while your own session keeps access too.

## Memory and session locking

- **Memory locking.** When `RLIMIT_MEMLOCK` is unlimited or at least 512 MiB (a vault at the default Argon2id cost of 256 MiB, plus as much again for the rest), all daemon memory is locked with `mlockall`, so keys never reach swap. vaultd first raises its soft limit to the hard one. Below that it warns ("the memory lock limit … is below the … needed") and runs unlocked. A vault made with a much higher cost (up to 1 GiB) may then fail to unlock with "not enough memory for this vault's key derivation" instead of swapping; raise the limit as below. Both units set `LimitMEMLOCK=infinity`, but a user unit cannot go above the limit the user manager itself was started with. Some systems, WSL among them, start it lower. To raise it, once, as root:

  ```sh
  sudo mkdir -p /etc/systemd/system/user@.service.d
  printf '[Service]\nLimitMEMLOCK=infinity\n' | sudo tee /etc/systemd/system/user@.service.d/memlock.conf
  sudo systemctl daemon-reload
  ```

  Then sign out and back in (on WSL: `wsl --shutdown` from Windows, then start it again). `grep VmLck /proc/$(pidof vaultd)/status` shows how much is locked; 0 kB means it is not.
- **The other programs.** `vault`, `vault-gui`, `vault-prompt`, `vault-native-host`, `vault-gpg` and `vault-sync` harden themselves first thing too (`vault_ipc::harden::harden_client`):
  - Linux: no core dumps (`RLIMIT_CORE` 0). Unlike vaultd they stay dumpable: `PR_SET_DUMPABLE` 0 would make `/proc/<pid>/exe` unreadable to vaultd, which names the connecting program by it in the pairing and approval windows. All memory is locked with `mlockall(MCL_CURRENT | MCL_FUTURE | MCL_ONFAULT)` only when `RLIMIT_MEMLOCK` is unlimited (after raising the soft limit to the hard one), as after the `memlock.conf` step above: under a finite limit an allocation past it would fail.
  - macOS: no core dumps and, in release builds, no debugger attach (`PT_DENY_ATTACH`; debug builds and tests skip it). Swap is always encrypted.
  - Windows: no Windows Error Reporting dumps or crash boxes, and a process ACL that keeps other programs of your user from reading memory (docs/windows.md, "Memory protection").
  - A step that fails is reported once on standard error (vault-sync: in its log) and the program goes on.
- **Locked secret buffers.** Whatever the limit, the secrets themselves live in `vault_secmem::SecretVec`: pages of their own, locked with `mlock` (Linux, macOS) or `VirtualLock` (Windows), left out of core dumps and zeroed in a forked child (Linux), and wiped and unlocked when dropped. That covers the master, vault and item keys, decrypted items and vault bodies, item and body encodings, every IPC frame read or written, the browser helper's messages and replies, and a password piped to `vault`. Keys go further on Linux 5.14 and later: `memfd_secret` takes their pages out of the kernel's own memory map (never for buffers that a system call must read). Secret memory is charged to the user's memory lock limit when first touched, and past the limit that touch kills the process (SIGBUS), so a process uses at most a quarter of its limit and at most 1 MiB of it (64 MiB when unlimited), and further keys use ordinary locked pages; a forked child gets no mapping of these pages (`MADV_DONTFORK`). The systemd units list `memfd_secret` in `SystemCallFilter` (no `@group` has it) and set `SystemCallErrorNumber=EPERM`, so a call missing from a filter fails and the code falls back instead of the daemon being killed; a test (`crates/vaultd/tests/units.rs`) checks every unit's filter. While such pages exist the kernel will not hibernate ([user guide](user-guide/02-unlocking.md#lock-and-unlock)); they are freed when the vault locks fully. A page or two each fits the usual 8 MiB limit; past it a buffer works unlocked, said once with `VAULT_LOG=debug`.
- **Freed memory.** Those encodings are sized in advance and written once, so no partial copy of a password is left behind by a growing buffer; a buffer that must grow (a long piped password) is copied into a new locked one and the old one wiped. The browser helper also wipes each reply after sending it, and stored SSH, OpenPGP and passkey private keys are wiped on drop even outside an item. egui, which draws the desktop app, keeps its own copies of text being typed and shown; those are not wiped.
- With the default `logind` feature, the daemon listens on the system bus and locks when logind announces suspend (`PrepareForSleep`) or any session `Lock`. Signals from anything other than logind's bus name are ignored.

## Checking a FIDO2 key

On Linux, macOS or Windows, with the key plugged in:

```sh
cargo run -p vault-hw --example fido2-check
```

It creates throwaway credentials, asks for hmac-secret twice in touch-only mode and, if you give a PIN, twice with the PIN, and prints PASS if the key returns the same secret each time. Touch the key whenever it blinks. On Linux it needs `libudev-dev` and `libhidapi-dev`, and access to `/dev/hidraw*`.

## Not done yet

- macOS: Secure Enclave slots and locking on screen lock or sleep (see [macOS](#macos)). Windows: see windows.md.
- Secret Service: approvals are not saved across restarts, and import cannot read GNOME Keyring or KWallet files without their service running.
- The desktop app (docs/desktop.md) has no file picker for imports and no revoke; use the CLI for revoke.

## Snapshots and backups

`Store::write` keeps the file it replaces in `<state>/snapshots/<unix time>-<reason>.svault` (reason `auto`, `merge`, `revoke`, `import` or `remove-slot`). `auto` and `merge` copies are at most one per ten minutes, a copy equal to the newest is skipped, and the newest 20 stay. `Request::Snapshots` lists them; `Request::ExportVault { snapshot }` returns the file or a snapshot (names must be ones the list gave) as `Response::Bytes`, for `vault backup`. Both need an unlocked vault and are refused for autofill clients.

`Store::log_activity` appends `time<TAB>event<TAB>who<TAB>ok` to `<state>/activity.log` (about the newest 2,000 lines kept; no item names, no secrets). `Daemon::handle` logs `init`, `pair`, `unlock`, `lock`, `add-slot`, `remove-slot`, `revoke`, `read-item`, `autofill`, `export-key`, `export-vault`, `import`, `delete-item`, `purge`, `revoke-app` (failures only for init, pair, unlock, add-slot, remove-slot, revoke and export-key); the SSH agent logs `ssh-sign` and the Secret Service `app-approval`. `Request::Activity { limit }` (at most 500, newest first) answers `Response::Activity`; autofill clients are refused. The file is not integrity protected. The synced, signed log (docs/design/activity-log.md) is separate: `crates/vaultd/src/actlog.rs` and `daemon/activity.rs` keep `<state>/log-head`, the encrypted `<state>/log-mirror` of entries not yet saved and the standby-signed `<state>/log-pending` notes of failed unlocks while locked, and `<state>/log-settings`, the privacy settings this device applied (format.md 8.6); `Request::ActivityAll`, `ActivitySettings` and `SetActivitySettings` serve the viewer and the privacy settings. The files are encrypted, but carry the slots they had when taken.
