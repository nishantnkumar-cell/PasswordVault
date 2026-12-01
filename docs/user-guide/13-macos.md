# 13. Installing and running on macOS

This chapter takes you from nothing to a working vault on a Mac: installing
Secret Vault, starting `vaultd`, turning on Touch ID, and connecting your
browser. It also lists what works differently from Linux and Windows.

Secret Vault runs on macOS 11 (Big Sur) or newer, on Apple silicon and on
Intel Macs.

- [Install from a release](#install-from-a-release)
- [Build from source instead](#build-from-source-instead)
- [Create your vault](#create-your-vault)
- [Quick unlock with Touch ID](#quick-unlock-with-touch-id)
- [When the vault locks by itself](#when-the-vault-locks-by-itself)
- [Copying passwords](#copying-passwords)
- [Security keys](#security-keys)
- [Unlock with the Secure Enclave](#unlock-with-the-secure-enclave)
- [Browser autofill](#browser-autofill)
- [SSH keys](#ssh-keys)
- [Where your files are](#where-your-files-are)
- [Upgrading and removing](#upgrading-and-removing)
- [Differences from Linux and Windows](#differences-from-linux-and-windows)
- [Troubleshooting](#troubleshooting)

## Install from a release

There are two downloads on the project's
[Releases page](https://github.com/nishantnkumar-cell/PasswordVault/releases).
Both work on every Mac (Apple silicon and Intel) and hold the same app:

| Download | Installs into | Needs |
|---|---|---|
| `SecretVault-<version>-macos.pkg` (**recommended**) | `/Applications`, for every account on the Mac | An administrator password |
| `secret-vault-<version>-macos-universal.tar.gz` | `~/Applications`, for your account only | Terminal, no administrator password |

Pick one. If you install the `.pkg` after the `.tar.gz`, it replaces the
`~/Applications` copy for you.

### With the installer (.pkg)

1. Download `SecretVault-<version>-macos.pkg`.
2. Double-click it in your Downloads folder. Releases after
   `0.2.0-beta.1` are signed with the project's Apple Developer ID and
   notarized by Apple, so the installer simply opens. Only if macOS stops
   it (`0.2.0-beta.1`, a build from a GitHub Actions run of a fork, or one
   you made yourself, which are not signed):
   - **macOS 15 (Sequoia) and newer:** macOS says it "cannot verify" the
     installer. Click **Done**. Open the Apple menu > **System Settings** >
     **Privacy & Security**, scroll down to **Security**, and click
     **Open Anyway** next to the line about `SecretVault-...pkg`. Enter
     your password, then click **Open Anyway** again.
   - **macOS 11 to 14:** right-click (or Control-click) the file, choose
     **Open**, then **Open** again.
3. Follow the installer: **Continue**, agree to the licence, **Install**,
   and enter your Mac's administrator password.
4. When it says the installation was successful, click **Close**.

It puts:

- **Secret Vault.app** in **Applications**, where Launchpad and Spotlight
  find it;
- the `vault`, `vaultd` and `vault-gpg` commands in `/usr/local/bin`, which
  every Terminal window already searches;
- a **launch agent** in `/Library/LaunchAgents`, so `vaultd` starts now and
  every time anyone signs in to this Mac, and starts again if it stops. Each
  account gets its own `vaultd` and its own vault; an account that never
  creates a vault just has an idle `vaultd`.

Prefer Terminal? This does the same, with no Gatekeeper step:

```sh
sudo installer -pkg ~/Downloads/SecretVault-<version>-macos.pkg -target /
```

### With the archive (.tar.gz, no administrator password)

1. Download `secret-vault-<version>-macos-universal.tar.gz`.
2. Double-click the file in Finder to unpack it.
3. Open **Terminal** (Applications > Utilities), type `cd ` (with a space),
   drag the unpacked folder onto the Terminal window, and press Return.
4. Run:

   ```sh
   ./install.sh
   ```

It does three things:

- puts **Secret Vault.app** in the `Applications` folder inside your home
  folder (`~/Applications`), where Launchpad and Spotlight find it;
- puts the `vault`, `vaultd` and `vault-gpg` commands in `~/.local/bin`;
- adds a **launch agent** in `~/Library/LaunchAgents`, so `vaultd` starts
  now and every time you sign in, and starts again if it stops.

If it says to add `~/.local/bin` to your `PATH`, run the command it prints,
then open a new Terminal window.

> **Why Terminal, and not a double-click?** `install.sh` also sets up the
> launch agent and the commands. The app in a signed release is notarized,
> so macOS opens it without asking. In an unsigned build (`0.2.0-beta.1`,
> or one you made yourself) macOS would refuse to open a downloaded copy
> ("Secret Vault can't be opened because Apple cannot check it"), so the
> install script clears that download flag on the copy it installs. If you
> ever see that message anyway, right-click (or Control-click) the app in
> Finder, choose **Open**, then **Open** again.

## Build from source instead

1. Install Apple's command line tools: `xcode-select --install` (accept the
   window that appears). You do not need the full Xcode app.
2. Install Rust from [rustup.rs](https://rustup.rs).
3. Build and package:

   ```sh
   git clone https://github.com/nishantnkumar-cell/PasswordVault.git
   cd PasswordVault
   cargo build --release
   contrib/macos/package.sh 0.0.0-local
   ```

4. In `target/packages`, double-click `SecretVault-0.0.0-local-macos.pkg`
   (a file you built yourself needs no Gatekeeper step), or unpack
   `secret-vault-0.0.0-local-macos-*.tar.gz` and run its `./install.sh`, as
   in [Install from a release](#install-from-a-release). This build is for
   your own kind of Mac only; the release downloads are universal.

To try things without installing, you can also run
`target/release/vaultd` in one Terminal window and `target/release/vault`
or `target/release/vault-gui` in another.

## Create your vault

Open **Secret Vault** from Launchpad or Spotlight. With no vault yet, the
setup wizard opens and walks you through the master password, the recovery
code, Touch ID and the browser
([desktop app, chapter 5](05-desktop-app.md#no-vault-yet-the-setup-wizard)).
Or use the command line: `vault init`
([Getting started](01-getting-started.md#create-your-vault)).

The steps are the same as on Linux and Windows, with two differences in the
wizard's **Unlock methods** step:

- **Touch ID** is offered instead of Windows Hello.
- **This computer's TPM chip** is not offered: Macs have no TPM.

## Quick unlock with Touch ID

Typing a long master password many times a day is tiresome. Quick unlock
lets Touch ID open the vault again after it locks, for a few hours after
you last unlocked it with your password.

How it works, in short: when the vault locks with quick unlock on, `vaultd`
keeps the vault key in its memory, wrapped under a random key. Touch ID
lets `vaultd` use it again. Touch ID never opens a vault on its own: after
the hours run out, after `vaultd` restarts (or the Mac restarts), or after
three failed tries, you need your password again.

**Turn it on**, after unlocking with your password:

- In the desktop app: **Unlock methods** > **Quick unlock with Touch ID**,
  pick the number of hours, press **Apply** and touch the sensor.
- Or on the command line:

  ```sh
  vault quick-unlock 8      # 8 hours after each full unlock (1 to 24)
  ```

**Use it:** when the vault is locked, press **Unlock with Touch ID** in the
app, or run `vault unlock --touch-id` (`--hello` works too).

The macOS window that appears says "vaultd is trying to unlock Secret
Vault". It accepts your fingerprint, a paired Apple Watch, or your Mac
login password if neither is there. Macs without Touch ID can still use
quick unlock with the login password.

**Turn it off:** pick **Off** in the app, or run `vault quick-unlock off`.
`vault lock --full` locks and forgets the quick unlock key right away.

## When the vault locks by itself

`vaultd` locks the vault, and wipes its keys from memory, as soon as any
of these happens:

- **You lock the screen**: Control-Command-Q, **Lock Screen** in the Apple
  menu, a hot corner, or closing the lid when your Mac asks for the
  password right away.
- **The Mac goes to sleep**, from the Apple menu, the lid, or idle sleep.
  macOS waits for `vaultd` to lock before it sleeps.
- **You switch to another account** with fast user switching (the user
  menu in the menu bar or Control Centre). The other account cannot use
  your vault while yours stays signed in in the background.
- **15 minutes pass without use** (`vaultd --idle-secs N` changes it), or
  `vaultd` stops.

The desktop app notices within two seconds and shows the lock screen. If
quick unlock is on, Touch ID opens it again; otherwise type your password.

Nothing to set up: the launch agent starts `vaultd` in your desktop
session, which is what it needs to see these. A `vaultd` you start over
SSH only sees sleep, and says so in its log
(`not in a desktop session, will not lock on screen lock or account switch`).

To check it: unlock the vault, lock the screen with Control-Command-Q,
sign back in, and run `vault status`. It says the vault is locked, and
`~/Library/Logs/vaultd.log` has a line like `vaultd: ScreenLock, locking`.

## Copying passwords

When you copy a password, code or card number in the desktop app, Secret
Vault does two things a normal copy does not:

- It **keeps the copy on this Mac.** Universal Clipboard normally passes
  whatever you copy to your iPhone, iPad and other Macs signed in to the
  same Apple Account. A copied secret is marked "this Mac only", so it
  never leaves the Mac.
- It **tells clipboard history apps to skip it** (Maccy, Paste, Raycast,
  Alfred and others that follow the [nspasteboard.org](http://nspasteboard.org)
  convention).

The app clears the clipboard 30 seconds later, when the vault locks and
when the app closes, unless you copied something else in the meantime.

To paste a password on your iPhone, use the iPhone app instead
([chapter 14](14-phone-apps.md)).

## Security keys

FIDO2 security keys (YubiKey, Nitrokey, Google Titan and others) work as on
Linux: plug the key in, then add it in the app (**Unlock methods** > **Add**
> **Security key**) or with `vault add-slot fido2`. The app asks for the
key's PIN itself; macOS shows no window of its own. No extra permission is
needed. A key slot added on a Mac unlocks on Linux and Windows too, and the
other way round. Chapter 2 has the details:
[Add a security key](02-unlocking.md#add-a-security-key-fido2).

Step by step in Terminal, for a key that has a PIN:

1. Plug the key in. On a MacBook, if macOS asks whether to allow the
   accessory to connect, click **Allow**.
2. Run `vault add-slot fido2 --label "my key"`.
3. Type your master password, then the key's PIN. (If the key has no PIN,
   just press Return; if it has one and you press Return, Secret Vault
   tells you it needs the PIN.)
4. When it says **Touch your security key**, touch the key while its light
   blinks, twice. It prints "Added slot ... and test-unlocked it."
5. To unlock with it later: `vault unlock --fido2`, then your master
   password, the PIN and one touch. A key slot always needs the password
   too.

Some keys (Feitian keys with "KB" in the name, for example) also act as a
keyboard: a touch while the light is not blinking types a code into the
window in front. That is harmless; wait for the blink and touch again.

To check a key before you add it:

```sh
cargo run -p vault-hw --example fido2-check
```

## Unlock with the Secure Enclave

The **Secure Enclave** is the security chip built into every Mac with
Apple silicon (M1 and later) and Intel Macs with a T2 chip (most models
from 2018 to 2020). It is the Mac's counterpart of the TPM chip in Windows
and Linux PCs, and Secret Vault uses it the same way: as a "this device"
unlock method.

**What it does.** A Secure Enclave slot needs both your master password and
this Mac. The enclave holds a key that never leaves the chip, not even to
macOS. So someone who copies your vault file (from a sync folder, a backup
or a stolen USB disk) can't open it on another computer, even if they
learn your password. Use it when you want that extra protection on the Mac
you use most.

**What it doesn't do.** You still type the master password; for unlocking
without typing, use [Touch ID quick unlock](#quick-unlock-with-touch-id),
which works together with this. A Secure Enclave slot is only for this
Mac: on your other computers and phones, the vault opens with its other
methods (keep at least the password and recovery code).

**Add it in the app.** Unlock the vault, then:

1. Click **Unlock methods** in the sidebar (under *Tools*).
2. Under **Add a method**, pick **Secure Enclave**.
3. Type your master password and click **Add**.

Secret Vault makes the key in the chip, then unlocks once with the new
slot to check it before keeping it. On a new vault the setup wizard offers
**This Mac's Secure Enclave** on its *Unlock methods* step.

**Or in Terminal:**

```sh
vault add-slot tpm --label "MacBook Air"     # asks for your master password
vault unlock --tpm                           # later: password + this Mac
```

(The command is called `tpm` on every system so scripts work everywhere.
On a Mac, `--pin` and `--pcr7` are refused: the Secure Enclave has no PIN
with a guess limit and no PCRs.)

**Check this Mac first (optional).** From the source folder, run
`contrib/macos/build-se.sh target/debug/examples` and then
`cargo run -p vault-hw --example tpm-check`. It prints PASS when a test
secret goes into the enclave and back. Or, in an installed copy, run
`"/Applications/Secret Vault.app/Contents/MacOS/vault-se" check`, which
prints `Secure Enclave OK`.

**When it stops working.** The slot belongs to this Mac's enclave. Erasing
the Mac (**Erase All Content and Settings**), restoring it from a backup
to new hardware, or a logic-board repair makes it unusable; unlock with
your password or another method, remove the old slot in **Unlock methods**,
and add a new one. Migration Assistant does not carry it
to a new Mac either.

**Post-quantum.** The Secure Enclave only knows the P-256 curve, which a
future quantum computer could break. Secret Vault stores only the half of
the exchange that is useless on its own: the vault file never contains the
enclave key's public key, so a copied file can't be attacked that way even
in the future. See [Post-quantum protection](02-unlocking.md#post-quantum-protection).

## Browser autofill

Chrome, Chromium, Microsoft Edge and Firefox work. Follow
[Browser autofill](04-browser-autofill.md). The setup wizard's browser step
registers the browser host for you; on the command line it is:

```sh
"/Applications/Secret Vault.app/Contents/MacOS/vault-native-host" --install <extension-id>
```

(With the `.tar.gz`, the app is in `$HOME/Applications` instead.)

That writes the host's manifest into each browser's folder under
`~/Library/Application Support/` (`Google/Chrome`, `Chromium`,
`Microsoft Edge` and `Mozilla`). Safari is not supported: it needs an app
extension built with Xcode.

## SSH keys

`vaultd` serves the ssh-agent protocol at
`~/Library/Application Support/vault/state/ssh-agent.sock`. Point SSH at it
in `~/.zprofile`:

```sh
export SSH_AUTH_SOCK="$HOME/Library/Application Support/vault/state/ssh-agent.sock"
```

The quotes matter, because the path has a space in it. In `~/.ssh/config`
the same goes for `IdentityAgent`:

```
Host *
    IdentityAgent "~/Library/Application Support/vault/state/ssh-agent.sock"
```

Setting `SSH_AUTH_SOCK` replaces macOS's own agent for that shell. Chapter
6 covers the rest: [SSH keys and git signing](06-ssh-and-git.md).

## Where your files are

| What | Where |
|---|---|
| The vault file | `~/Library/Application Support/vault/vault.svault` |
| Pairing tokens and client settings | `~/Library/Application Support/vault/` |
| Daemon state, socket and ssh-agent socket | `~/Library/Application Support/vault/state/` |
| The app and its programs | `/Applications/Secret Vault.app` (`.pkg`) or `~/Applications/Secret Vault.app` (`.tar.gz`) |
| The commands | `/usr/local/bin` (`.pkg`) or `~/.local/bin` (`.tar.gz`), as links into the app |
| The launch agent | `/Library/LaunchAgents/dev.passwordvault.vaultd.plist` (`.pkg`) or `~/Library/LaunchAgents/dev.passwordvault.vaultd.plist` (`.tar.gz`) |
| The uninstaller (`.pkg`) | `/Applications/Secret Vault.app/Contents/Resources/uninstall.sh` |
| vaultd's messages | `~/Library/Logs/vaultd.log` (open it with the Console app) |

If you set `XDG_DATA_HOME`, `XDG_CONFIG_HOME` or `XDG_STATE_HOME`, Secret
Vault uses those folders instead, as on Linux.

The `Library` folder is hidden in Finder: press Command-Shift-G and type
`~/Library/Application Support/vault`.

Back up `vault.svault` the way you back up other files. Time Machine copies
it too; the file is encrypted, so that is safe.

## Upgrading and removing

**Upgrade:** download the newer release and install it the same way you
installed the first one: open the newer `.pkg`, or run the newer archive's
`./install.sh`. Either replaces the app, keeps your vault and settings, and
restarts `vaultd`. Neither goes back to an older version by accident: the
`.pkg` refuses (the installer says the installation failed, and
`/var/log/install.log` says why), and `install.sh` asks first. See
[Versions, downloads and upgrading](11-versions-and-upgrades.md).

**Stop vaultd** for now (it starts again at the next sign-in):

```sh
launchctl bootout gui/$(id -u)/dev.passwordvault.vaultd
```

**Stop cloud sync's helper** for now:

```sh
launchctl bootout gui/$(id -u)/dev.passwordvault.vault-sync
```

**Remove Secret Vault installed with the `.pkg`:**

```sh
sudo "/Applications/Secret Vault.app/Contents/Resources/uninstall.sh"
```

It stops `vaultd` and `vault-sync` for everyone signed in, and removes the
app, the launch agents, the commands in `/usr/local/bin` and the browser registrations that
point at the app. Your vault file stays, in every account; copy it
somewhere first if you need it, or delete the `vault` folder too.

**Remove Secret Vault installed with `install.sh`** (your vault file stays
here too):

```sh
launchctl bootout gui/$(id -u)/dev.passwordvault.vaultd
launchctl bootout gui/$(id -u)/dev.passwordvault.vault-sync
rm ~/Library/LaunchAgents/dev.passwordvault.vaultd.plist \
   ~/Library/LaunchAgents/dev.passwordvault.vault-sync.plist
rm -r "$HOME/Applications/Secret Vault.app"
rm ~/.local/bin/vault ~/.local/bin/vaultd ~/.local/bin/vault-gpg ~/.local/bin/vault-sync
```

## Differences from Linux and Windows

| | macOS | Linux | Windows |
|---|---|---|---|
| Install | Installer `.pkg` (admin password, all accounts), or `.tar.gz` with `install.sh` (no admin rights) | `.deb`, or `.tar.gz` with `install.sh` | Installer, no admin rights |
| Starts at sign-in | Launch agent | systemd user service | Run key (`vaultw.exe`) |
| Quick unlock | Touch ID, Apple Watch or login password | Not yet | Windows Hello |
| "This device" slot (`add-slot tpm`) | Secure Enclave (Apple silicon or T2), no PIN | TPM, optional PIN and PCR 7 | TPM, optional PIN and PCR 7 |
| Security key PIN | Typed in the app | Typed in the app | Windows asks in its own window |
| Browsers | Chrome, Chromium, Edge, Firefox (not Safari) | Chrome, Chromium, Edge, Firefox | Chrome, Edge, Firefox |
| Copied secrets kept out of clipboard history | Yes (marked so clipboard managers skip them), and off Universal Clipboard | Desktop app: where the clipboard manager honours KDE's hint, such as KDE Plasma's | Yes |
| Locks on screen lock and sleep | Yes, and when you switch to another account | Yes | Yes |
| Keys kept out of crash dumps | Yes | Yes | Not yet |
| Keys kept out of swap | Swap is always encrypted by macOS | Yes (memory locked) | Not yet |
| Debuggers kept out of vaultd | Yes (`PT_DENY_ATTACH`) | Yes | Not yet |
| Apps keep passwords in the vault (Secret Service) | Not applicable | Yes, opt-in | Not applicable |

The vault file is the same everywhere: one made on a Mac opens on Linux and
Windows, and you can [sync](10-sync.md) it between them. TPM and Secure
Enclave slots made on another computer don't work on this one; use the
password, a security key or the recovery code there.

## Troubleshooting

**The app or `vault` says it can't reach vaultd.** macOS may be holding it
back: open **System Settings > General > Login Items & Extensions**, allow
Secret Vault's background items (listed under Secret Vault, or as `vaultd`
and `vault-sync`; versions up to `0.2.0-beta.2` show `sh`), then sign out and
in. Otherwise check that it runs:
`launchctl print gui/$(id -u)/dev.passwordvault.vaultd | grep state`. If it
isn't running, look at the end of `~/Library/Logs/vaultd.log`. To start it
again: `launchctl kickstart gui/$(id -u)/dev.passwordvault.vaultd`.

**Touch ID says it cannot ask from here.** `vaultd` must run in your
desktop session. The launch agent does; a `vaultd` started over SSH does
not.

**Touch ID is locked.** After too many failed fingerprints, macOS needs
your login password once. Lock the screen and sign in with your password,
then try again.

**The approval window doesn't appear when pairing.** It is a separate
program, `vault-prompt`, which must be next to `vaultd`. In the installed
app it always is; if you run programs from a build folder, run `vaultd`
from `target/release` too.

**"Secret Vault can't be opened."** See the note under
[With the archive](#with-the-archive-targz-no-administrator-password).

**The installer "cannot be verified" or "can't be opened".** That copy is
not signed (`0.2.0-beta.1`, or a build you made); step 2 of
[With the installer](#with-the-installer-pkg) shows how to open it anyway.
In a signed release, the lock at the top right of the installer window
shows the developer's name and "Developer ID Installer".

**"This Mac has no Secure Enclave."** Intel Macs without a T2 chip don't
have one; use a security key for the same kind of protection.

**"Cannot start the Secure Enclave helper."** `vault-se` must be next to
`vaultd`. The installed app has it; if you run `vaultd` from a build
folder, run `contrib/macos/build-se.sh` once to put it in `target/release`.

**"This slot was made by another Mac's Secure Enclave."** The vault came
from another Mac through sync or a copy, or this Mac was erased. Unlock
another way and add a new Secure Enclave slot.

**The installation failed.** Open the Console app, or run
`grep -i "secret vault" /var/log/install.log | tail`. The usual reason is
that a newer Secret Vault is already installed; remove it first (see
[Upgrading and removing](#upgrading-and-removing)) if you really want the
older one.

**Two `vaultd` launch agents.** If you used `install.sh` once and the
`.pkg` later, the installer removes the `install.sh` copy (the app in
`~/Applications`, its launch agent and its links in `~/.local/bin`) and
points that account's browsers at the new app. The other way round,
`install.sh` stops and asks you to run the `.pkg` uninstaller first.
