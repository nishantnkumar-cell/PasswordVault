# 8. Troubleshooting, backups and safety tips

## Where your files are

| What | Linux | Windows |
|---|---|---|
| Vault file | `~/.local/share/vault/vault.svault` | `%LOCALAPPDATA%\vault\vault.svault` |
| Daemon state (pairings, rollback counter) | `~/.local/state/vault/` | `%LOCALAPPDATA%\vault\state\` |
| CLI pairing token | `~/.config/vault/token` | `%APPDATA%\vault\token` |
| Desktop app token | `~/.config/vault/desktop-token` | `%APPDATA%\vault\desktop-token` |
| Browser host token | `~/.config/vault/native-host-token` | `%APPDATA%\vault\native-host-token` |
| Daemon address | `$XDG_RUNTIME_DIR/vault/vaultd.sock` | `\\.\pipe\vaultd-<your SID>` |

The Linux paths follow `XDG_DATA_HOME`, `XDG_STATE_HOME` and
`XDG_CONFIG_HOME` when those are set. `vaultd --vault PATH` uses another
vault file, and `VAULT_SOCKET` points clients at another daemon address.

## Back up your vault

The vault file is encrypted, so a copy is as safe as the original. Copy it
to a USB drive or another disk now and then:

```sh
cp ~/.local/share/vault/vault.svault /media/usb/vault-2026-10-20.svault
```

```powershell
Copy-Item "$env:LOCALAPPDATA\vault\vault.svault" E:\vault-2026-10-20.svault
```

Or ask `vaultd` to save it, which also works when the daemon runs as its
own system user and you cannot read the file directly (the vault must be
unlocked):

```sh
vault backup /media/usb/vault-2026-11-11.svault
```

It refuses to replace an existing file unless you add `--force`.

Keep your recovery code separately from the backup. A backup can be opened
with any slot it had when it was copied, including ones you later removed;
after `vault revoke`, replace your backups too.

### Automatic snapshots

Before it replaces your vault file with a merged, imported, re-keyed or
slot-removed version, `vaultd` keeps a copy of the file as it was, in its
state folder (`snapshots/`, table above). Ordinary edits keep a copy at most
every ten minutes. The newest 20 copies stay. `vault snapshots` lists them:

```
2026-11-11 08:14:02      4890 bytes  000001794…-revoke
```

A bad merge, a wrong import or a revoke you regret can be undone by saving
the copy from before it and putting it back:

```sh
vault backup --snapshot 000001794…-revoke ~/before-revoke.svault
# stop vaultd (systemctl --user stop vaultd, or quit it), then:
cp ~/before-revoke.svault ~/.local/share/vault/vault.svault
```

Start `vaultd` again and unlock. If it says the file is older than one it saw
before, that is the rollback check doing its job: delete `generations` in the
state folder to accept the older file. A snapshot opens with the slots it had
when it was taken, so after a revoke it is as sensitive as an old backup:
delete snapshots from before it (the files in `snapshots/`) once you no
longer need them. Restoring is manual on purpose; there is no `vault restore`
command yet, and the desktop app does not show snapshots.

## See what has been using your vault

`vault activity` shows the newest entries of a log that `vaultd` keeps in its
state folder (`activity.log`, table above): unlocks (and wrong passwords),
pairings, items read or autofilled, exports, imports, deletes, revokes, key
slots added or removed, SSH signatures, and programs approved or declined for
the Secret Service on Linux.

```
vault activity --last 10
2026-11-11 08:20:41  unlock         vault-gui
2026-11-11 08:19:03  unlock         cli  (failed)
```

If you see an unlock you did not do, or a program you do not know, run
`vault revoke` and change your master password. The log holds no passwords and
no item names, only what happened, when, and which paired program asked. It
is a plain text file on your own computer, so anyone who controls your account
can edit it: read it as a hint, not as proof. It keeps about the last 2,000
entries. It is the same on Linux, Windows and macOS (macOS and Windows have
no Secret Service entries). The desktop app does not show it.

### The signed activity log of every device

Besides that local file, each device keeps a log inside the vault itself:
signed with the device's own key, each entry chained to the one before,
and synced, so every device can see what the others did. It records
unlocks (with the method), failed unlock attempts (also those made while
the vault was locked; they show as "recorded while locked"), locks, items
opened, fills, exports and changes of unlock methods. It never holds
passwords, page addresses or titles: the title is looked up when you look.

```
vault activity --all-devices
device 1a2b3c4d5e6f7081 "Work laptop" (this one): intact
device 99aa77bb66cc5544 "Home PC": chain intact; signatures match the device key in its registry record, which is not verified (...)
2026-12-17 08:20:41  5e6f7081  unlock                 cli  [password]
2026-12-17 08:19:03  5e6f7081  unlock failed            [password, recorded while locked]  (failed)
```

The status says whether a device's log checks out: **intact** (this
device's own log, checked with its own key); **chain intact** (another
device's log checks with the key in its entry in the device list; that key
is trusted the first time it is seen, so compare the device's safety code
in `vault devices` with the one the device itself shows); **gap** (entries
missing in the middle); **broken** (an entry or signature was changed, or
two devices share one id); **unverified** (no signed entry in the device
list for it, or parts signed by a key it does not hold, such as a device
that replaced its keys); **missing or never written** (a device in the
list with no log: an older version, or its log was deleted).
Anything but intact deserves a look: someone with your vault key can
delete a device's log, but not rewrite it unseen. "own log rolled back"
means this device's newest entries disappeared from the vault (an old
copy was synced over it, or someone deleted them).

`vault activity --export FILE` saves the signed log for an investigation,
and `vault activity --verify FILE` checks such a file.

Privacy settings, synced to all your devices:

```
vault activity --settings
vault activity --detail unlocks     # or full (the default)
vault activity --keep 30            # 30, 90 (the default) or 365 days
```

*Unlocks only* stops logging items opened, fills and codes, and no entry
names an item; earlier entries are not rewritten. Logging less or keeping
entries for a shorter time asks for your master password. Your other
devices keep their setting until you confirm the change on each of them:
`vault activity --settings` there shows it as waiting, and
`vault activity --confirm` (with the master password) applies it. Longer
times and more detail apply everywhere at the next unlock. Every change is
itself logged, with the old and the new setting. Entries older than the
time you keep are deleted at the next unlock (the log then says "older
history pruned"). Each device keeps at most about 128 KiB of log, and all
devices together about 1 MiB; the oldest go first.

## Move the vault to another computer

If you use [sync](10-sync.md), install Secret Vault on the new computer
and **join** the synced vault instead; there is nothing to copy. Otherwise:

1. Install Secret Vault on the new computer ([chapter 1](01-getting-started.md)).
2. Copy the vault file to the path in the table above (Linux and Windows
   use the same format, so it can go either way).
3. Start `vaultd`, then pair each program again (`vault pair --password`).
4. A TPM slot belongs to the old computer and will not work on the new
   one. Unlock with the password or recovery code, remove the old TPM slot
   and add a new one.

## Common problems

**The build fails with "requires rustc 1.xx or newer" or an edition error**

Your Rust is older than the project's crates expect. Run `rustup update`
(all systems) and build again. `rustc --version` shows what you have; the
project is tested with the latest stable release.

**Setup closed before you could save the recovery code**
The code is shown only once, but you can replace it. Unlock with your master
password, open **Unlock methods**, add a new **Recovery code** and save it,
then **Remove** the old one. In versions before 0.2.0-beta.3 a new vault
could lock itself straight away when `vaultd` had been running for more than
15 minutes; restart `vaultd` just before creating a vault there.

**"cannot reach vaultd ... Is it running?"**
Start the daemon: `vaultd`, `systemctl --user start vaultd`, or
`vaultw.exe` on Windows (or sign out and back in, if it starts at sign-in).
On Windows, `%LOCALAPPDATA%\vault\state\vaultd.log` says why it stopped. If it runs as the Linux system
service, check it with `systemctl status vaultd@$USER` and start it with
`sudo vault-setup-user enable $USER`; programs find its socket by
themselves unless `VAULT_SOCKET` points somewhere else.

### The browser asks for a security key when a website wants a passkey

That prompt is your browser's own, not Secret Vault's. Open the extension:

Click **Settings** at the bottom.

- The **Passkeys** switch is greyed out with a note: set up a security key,
  Touch ID or Windows Hello first ([Passkeys](04-browser-autofill.md#passkeys)),
  then turn the switch on.
- The switch is off: turn it on and allow access to websites, then reload
  the page.
- The switch is on: reload the page. Pages opened before you turned them on
  don't use Secret Vault yet. In Firefox, a temporary add-on loaded from
  `about:debugging` goes away when Firefox closes; load it again.

### The approval window fails with SIGSYS

"Could not show the approval prompt: the approval window failed (signal: 31
(SIGSYS))": the service's security filter killed the window, because your
graphics driver uses a system call it did not allow. `journalctl -k | grep
type=1326` shows the number; 27 is `mincore`. Service files from this version
allow it. For an older one, create
`~/.config/systemd/user/vaultd.service.d/10-approval-window.conf` with:

```ini
[Service]
SystemCallFilter=mincore
```

Then run `systemctl --user daemon-reload` and `systemctl --user restart
vaultd`, and unlock again.

**Quick unlock on Linux says "no password dialog could be shown"**
Your desktop's polkit agent is not running, or you are signed in over SSH,
where there is no desktop to ask in. Unlock with your master password. On
a desktop without its own agent (some window managers), start one such as
`lxpolkit` or `polkit-gnome-authentication-agent-1` at sign-in.

**Quick unlock on Linux says "polkit does not know dev.passwordvault.quick-unlock"**
The policy file is missing: reinstall the package, run `get.sh` again, or
copy `contrib/polkit/dev.passwordvault.quick-unlock.policy` to
`/usr/share/polkit-1/actions/`. If it says polkit "does not let this
vaultd ask", run `sudo vault-setup-user refresh`, which lists every
`vault-<login>` account in that file.

**Add code says "no QR code found" or "not for an authenticator app"**

"No QR code found": the image is too small, blurry or cut off. Take the
screenshot again closer to the code (crop away the rest of the page), or
paste the setup key from the site's "Can't scan it?" link instead. "Not for
an authenticator app": the image holds a different QR code, such as a link
to download an app; look for the one shown after you choose "authenticator
app". "Google Authenticator export": the vault can't read Google
Authenticator's "Transfer accounts" code yet; add each code from its site.
On Linux under Wayland, dragging an image onto the window does nothing;
type the image's path into **Or a QR image** instead.

### Browse opens no file window on Linux

"No file dialog opened: this desktop has neither xdg-desktop-portal nor
zenity": the **Browse…** buttons (Import, key files, QR pictures, Save as)
use your desktop's file window through xdg-desktop-portal, and zenity when
there is no portal. Some window managers and minimal installs have neither.
Type the file's path into the box next to the button instead, or install
one of them, for example on Debian or Ubuntu:

```sh
sudo apt install xdg-desktop-portal-gtk   # or: sudo apt install zenity
```

Then sign out and back in. Windows and macOS always have a file window.

**Linux: Secret Vault is missing from the app menu, or the menu entry does nothing**

An app menu entry in your home folder,
`~/.local/share/applications/dev.passwordvault.app.desktop`, replaces the
package's own. Older ways of installing (`install.sh`, `get.sh
--user-service`, a build from source) made one that starts
`~/.local/bin/vault-gui`; once that program is gone, the entry is broken.
Installing or upgrading the package from 0.2.0-beta.5 on moves it to
`~/.local/share/vault/replaced` by itself. By hand:
`rm ~/.local/share/applications/dev.passwordvault.app.desktop`, then sign
out and in (on KDE, `kbuildsycoca6` is enough).

**Clicking a sidebar category seems to do nothing**

Look at the top of the middle column: it names the category you chose,
such as **Secure notes**. If the category is empty, the list says so, for
example "No secure notes yet.", and points you to the **New** button
at the top right. If the
heading doesn't change and the entry in the sidebar isn't highlighted,
the click didn't reach the app: on Windows, check that no other window
(such as the vault's approval window) is on top, and update the app from
the latest installer. Releases before this fix looked the same in every
category; see the [release notes](../release-notes.md).

**"no vault; run `vault init`"**
There is no vault file at the expected path. Create one, or start `vaultd
--vault PATH` with the path of your existing file.

**The client says it is not paired, or "The vault no longer knows this app"**
Pair it again: `vault pair`, the desktop app's pairing screen, or the
extension's **Connect** button.

**No approval window appears when pairing**
The window is `vault-prompt`, which must be in the same folder as `vaultd`
(or named by the `VAULT_PROMPT` variable, which is used only when it is an
absolute path to a file that only you or root can write; otherwise `vaultd`
prints "ignoring VAULT_PROMPT" and looks next to itself) and needs a desktop session. If
`vaultd` runs as a systemd user service, the session must have passed
`DISPLAY` or `WAYLAND_DISPLAY` to it (desktop environments normally do).
A `vaultd` started with `--no-prompt` or running as the Linux system user
never shows it. In all these cases, pair by proving an unlock method:
`vault pair --password`.

**The Allow button in the approval window is grey**
It stays grey for about a second after the window gets the focus, and starts
over if you click another window and come back. Wait a moment, then press it.

**"a request is already waiting" or pairing refused right after a denial**
Only one approval window is open at a time, and after a denial or timeout
new requests are refused for 10 seconds. Wait and try again.

**"too many failed attempts; try again in N s"**
After 3 wrong unlock attempts each failure doubles a wait, up to 5 minutes.
Wait it out; restarting `vaultd` also clears it.

**Security key not found or not responding**
- Windows: the touch and PIN happen in Windows' own security key window,
  which may open behind other windows; check the taskbar. On a Windows 10
  build too old for Windows' security key service, vaultd needs to run as
  administrator, or update Windows.
- Linux: check that your user can open `/dev/hidraw*`; for the system-user
  setup, install `contrib/udev/70-vault-fido.rules`.
- **"this security key has a PIN and needs it to register a credential"**
  (Linux and macOS): run `vault add-slot fido2` again and type the key's
  PIN at "Security key PIN" instead of pressing Enter. Unlocking with that
  slot (`vault unlock --fido2`) asks for the PIN too.
- **Touching the key types numbers** into a window: some keys (for example
  Feitian keys with "KB" in their name) also act as a keyboard and type a
  one-time code when touched while no request is waiting. Wait until
  Secret Vault says "Touch your security key" and the key's light blinks,
  then touch it. If the request times out, run the command again.
- **"CTAP2_ERR_PIN_INVALID"**: the PIN was mistyped. After several wrong
  PINs in a row the key asks you to remove and reinsert it, and after 8 it
  locks itself for good, so check the PIN before trying again.
- Run `cargo run -p vault-hw --example fido2-check` to test the key on its
  own. On a Mac or Linux, `fido2-token -I <device>` from libfido2 (Homebrew:
  `brew install libfido2`) shows whether the key has a PIN (`clientPin`)
  and supports `hmac-secret`.

**TPM slot stopped working**
If it was added with `--pcr7`, a change to Secure Boot or a firmware update
makes it unusable. Unlock with another slot, `vault rm-slot` the TPM slot and
add it again. With a PIN, too many wrong PINs put the TPM into its own
lockout for a while.
On Windows, a TPM slot made under Linux on the same computer does not open
(and the other way round); the error says which system made it. Add a TPM
slot from each system.

**Unlocking with your phone doesn't start, or times out**
- Bluetooth must be on on both the phone and the computer, and both need an
  internet connection: they meet through the phone maker's relay, and
  Bluetooth only proves they are near each other.
- Linux: `bluetoothctl show` should list an adapter with `Powered: yes`. If
  it lists nothing, start the BlueZ service
  (`sudo systemctl enable --now bluetooth`).
- Windows: phone unlock needs Windows 11 version 23H2 or later. The QR code
  is in Windows' own window, which may open behind other windows; check the
  taskbar.
- Confirm on the phone within two minutes, then try again.
- If the app says the vault has no phone method, add one first
  ([Unlock with your phone](02-unlocking.md#unlock-with-your-phone)).
- If you deleted the **vault.local** passkey on the phone, that method can
  no longer open the vault. Unlock with your password and another method,
  remove the phone method and add the phone again.

**A Windows TPM slot says "Old Windows Hello slot, no longer used"**
The slot was added by a very early version, before Windows TPM slots were
sealed inside the TPM. It no longer unlocks the vault, because a future
quantum computer could break it. Unlock with your master password or
recovery code, add the TPM again and remove or revoke the old slot, as in
[Post-quantum protection](02-unlocking.md#post-quantum-protection).

**"no usable TPM 2.0" on Windows**
Press Win+R, run `tpm.msc` and check that the TPM is ready and its
specification version is 2.0. If no TPM is found, turn it on in the
firmware settings (often called fTPM, PTT or Security Device). Then run
`cargo run -p vault-hw --example tpm-check` from the source folder.

**No "Unlock with Windows Hello" button, or `vault unlock --hello` says quick unlock is not available**
- Quick unlock must be on: `vault quick-unlock` shows the setting.
- It only works after a full unlock (password, security key, TPM or
  recovery code) since `vaultd` started, and only for the hours you chose.
- Since this version, when quick unlock is not available the command says
  so at once and no Touch ID or Windows Hello check appears.
- Three failed or cancelled Windows Hello checks switch it off until the
  next full unlock, and so does `vault lock --full`.
- If Windows says Windows Hello is not set up, add a PIN, face or
  fingerprint in Settings > Accounts > Sign-in options. `cargo run -p
  vault-hw --example hello-check` tests it on its own.
- If the Windows Security window doesn't come to the front, look for it on
  the taskbar.

**`vault status` warns that the vault file is older than one vaultd saw before**
`vaultd` remembers how many times the vault has been saved. A file with a
lower count means an older copy replaced the current one, which is how an
attacker could bring back a password you changed or a slot you revoked.
Items can still be read, but every change is refused.

- If you did not restore anything, treat it as tampering: find out where
  the file came from before using it.
- If you restored a backup on purpose, stop `vaultd`, delete the
  `generations` file in the daemon state folder (table above), and start
  `vaultd` again. It then accepts the restored file.

**ssh says "Permission denied (publickey)" or `ssh-add -L` shows nothing**
The vault is locked, or `SSH_AUTH_SOCK` does not point at the vault's agent.
Unlock, run `eval "$(vault ssh agent)"` (or the PowerShell line on Windows)
and try again. On Windows use `C:\Windows\System32\OpenSSH\ssh.exe`, not the
`ssh` from Git for Windows.

**The browser says "Specified native messaging host not found"**
Run `vault-native-host --install` again with the extension ID shown in the
browser ([chapter 4](04-browser-autofill.md#2-register-the-native-host)).

**Apps don't save passwords in the vault (Linux)**

- vaultd's log says another Secret Service is running: GNOME Keyring or
  KWallet still owns it. Turn theirs off as in
  [chapter 12](12-secret-service.md#turn-it-on), log out and in, then run
  `systemctl --user restart vaultd`.
  `busctl --user status org.freedesktop.secrets` shows which program owns
  the name.
- An app says access was denied: someone chose Deny in the approval
  window, or no window could open (vaultd needs a display, as for
  pairing). Wait a minute, try again and choose Allow.
- An app asks again for a password it saved before: the vault was
  probably locked, and apps can't find anything then. Unlock the vault and
  restart the app.
- Passwords from GNOME Keyring are missing: they stay in GNOME Keyring
  until you import them. Turn GNOME Keyring's Secret Service back on,
  restart vaultd without `--secret-service`, run `vault apps import` (or
  **App passwords → Import** in the desktop app), then switch again
  ([chapter 12](12-secret-service.md#turn-it-on)).
- `vault apps import` says "vaultd is the Secret Service now": vaultd is
  serving it, so there is no other keyring to read. Do the same as above.

## Unpair a program

There is no command to unpair a single program yet. To make the vault
forget **all** pairings:

1. Stop `vaultd`.
2. Delete the `clients` file in the daemon state folder (table above).
3. Start `vaultd` and pair the programs you still use again.

Deleting a program's token file only makes that program forget its pairing;
the daemon would still accept a copy of that token.

## Safety tips

- **Lock when you step away.** `vault lock`, Ctrl+L in the app, or lock your
  screen; the vault locks with it on Linux and Windows.
- **Keep the recovery code offline.** It opens the vault on its own.
- **Approve only what you started.** If an approval window appears and you
  did not just pair something, sign, or log in, press **Deny**.
- **Unlock outside the browser** when you can. Typing the master password in
  the extension's popup works, but it passes through the browser.
- **Delete import files** right after importing.
- **Windows:** turn on BitLocker or Device Encryption (Settings > Privacy &
  security > Device encryption). vaultd keeps keys out of the page file and
  crash reports itself, but hibernation and a blue screen write all of memory
  to disk, and only disk encryption protects those files.
- **Linux, stronger setup:** run `vaultd` as its own system account
  (the .deb and Arch packages and `get.sh` do; or
  `contrib/systemd/vaultd@.service`) so programs running as you cannot read
  its memory.

## Licence

Secret Vault is licensed under the
[PolyForm Noncommercial License 1.0.0](../../LICENSE.md). You may use,
change and share it for personal, research, educational and other
noncommercial purposes. Commercial use is not permitted.

Secret Vault also contains other people's libraries, each under its own
licence. `THIRD-PARTY-NOTICES.txt` lists them with their licence texts; the
desktop downloads install it:

| System | Where to find it |
|---|---|
| Windows | The folder Secret Vault is installed in |
| Linux, `.deb` and Arch | `/usr/share/doc/secret-vault/` (Arch also `/usr/share/licenses/secret-vault/`) |
| Linux and macOS, `.tar.gz` | The top folder of the archive |
| macOS app | Inside `Secret Vault.app`, in `Contents/Resources/` |

Some of the Linux libraries are under the GNU Lesser General Public License.
You may change those parts and use your changed copy with Secret Vault: each
release offers their source, and `LICENSE.md` gives the permission. The phone
apps do not include the notices yet.
