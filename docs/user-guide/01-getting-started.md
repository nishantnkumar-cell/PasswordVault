# 1. Getting started

By the end of this chapter you will have `vaultd` running, a new vault
created and unlocked, your recovery code written down, and the `vault`
command paired with the vault.

There are no ready-made installers yet, so you build Secret Vault from its
source code. That takes one command once the tools are installed.

- [Linux](#linux)
- [Windows](#windows)
- [macOS](#macos)
- [Create your vault](#create-your-vault) (all systems)

**Tool versions.** Secret Vault follows the latest stable Rust (tested with
Rust 1.99). If you installed Rust a while ago, run `rustup update` before
you build; an old compiler fails with errors such as "package requires
rustc 1.xx or newer" or "feature `edition2024` is required". The same
command works on Linux, Windows and macOS.

## Linux

### The easiest way: one command

Open a terminal and run:

```sh
curl -fsSL https://raw.githubusercontent.com/nishantnkumar-cell/PasswordVault/main/contrib/linux/get.sh | bash
```

It downloads the newest release, checks it against the release's
fingerprints (`SHA256SUMS.txt`), and sets everything up. It asks for your
password once (`sudo`), because it runs `vaultd` as its own system account,
`vault-<your login>`: programs running as you then cannot read the daemon's
memory, and your keys never reach swap. It also copies a vault you made
earlier with the per-user service (the old copy stays as a backup).
Afterwards go to [Create your vault](#create-your-vault): the `vault`
command and the app find the service by themselves, with no setting and no
new terminal needed. To upgrade, run the same command
again: it keeps your vault, and restarting vaultd locks it, so unlock it
once afterwards.

On a computer shared by several people, each person runs the command once
as themselves (or, with a package, `sudo vault-setup-user enable <login>`
once for each person). Everyone gets their own vault
(`/var/lib/vault/<name>`), their own master password and their own
`vaultd@<name>`, which runs as its own account `vault-<name>` and answers
only its owner. So a fault in one person's daemon cannot reach anyone
else's memory or vault file.

In this mode there is no approval window, because the daemon has no
desktop: you pair the browser and other programs by proving your password
(`vault pair`), and keys that ask before each use and Secret Service
(chapter 12) are not available. If you want those, run the installer with
`--user-service` instead: it puts the programs in `~/.local` and runs vaultd as
you. It asks for `sudo` once, to add you to the `tss` group (so TPM unlock
works) and, on some systems, so that vaultd can keep keys out of swap. `--help` lists every option, and `--uninstall`
removes the programs and the lines older versions added to your shell
start-up files. It never deletes a vault or anyone's `vault-<name>` account.

Quick unlock works in this mode too: your desktop asks for your login
password or fingerprint (see
[Quick unlock on Linux](02-unlocking.md#quick-unlock-on-linux-login-password-or-fingerprint)).

### Another easy way: one package, everything in one go

Download a release from the project's
[Releases page](https://github.com/nishantnkumar-cell/PasswordVault/releases)
and install it with your system's package manager:

- **Debian 13, Ubuntu 24.04 or newer:**
  `sudo apt install ./secret-vault_<version>_amd64.deb`
- **Arch Linux (and Manjaro, EndeavourOS):**
  `sudo pacman -U secret-vault-<version>-x86_64.pkg.tar.zst`

The package installs everything at once: the programs, the desktop app's
menu entry, the system service, the rule that lets it use security keys,
access to the TPM, and the quick unlock setting. Because you installed it
with `sudo`, it also makes your own `vault-<your login>` account and starts
your `vaultd@<your login>` straight away, and it copies a vault you made
earlier with the per-user service. Then open **Secret Vault** from the app
menu and go to [Create your vault](#create-your-vault).

Other people on the same computer each need their own daemon. An
administrator runs this once for each of them:

```sh
sudo vault-setup-user enable alex      # alex's own vault-alex account and vaultd@alex
sudo vault-setup-user list             # who is set up, and whether it runs
sudo vault-setup-user disable alex     # stop it (the vault stays)
sudo vault-setup-user purge alex --yes # delete alex's vault and account for good
```

Upgrading later is the same install command with the newer file: running
daemons restart on the new version (so they are locked until unlocked
again). See [Versions, downloads and upgrading](11-versions-and-upgrades.md).

**Installing over an older setup.** Each install and upgrade checks what
earlier ways of installing left behind and fixes it, so the package's own
programs are the ones that run:

- A vault made with the per-user service (`~/.local/share/vault`) is copied
  to `/var/lib/vault/<you>`; the original stays as a backup.
- Cloud sync comes along: the `cloud` folder (this computer's access to the
  sync server) moves next to the vault, the sync helper runs as
  `vault-sync@<you>`, and vaultd syncs with the new place.
- Programs in `~/.local/bin`, an app menu entry in
  `~/.local/share/applications` and the per-user `vaultd`/`vault-sync`
  services are turned off and moved to `~/.local/share/vault/replaced`
  (nothing is deleted; remove that folder once all is well). Browser
  connections that used `~/.local/bin/vault-native-host` switch to
  `/usr/bin/vault-native-host`.
- Copies an older `get.sh` put in `/usr/local` are removed.

The install prints what it moved.

**Removing it.** `sudo apt remove secret-vault` or `sudo pacman -R
secret-vault` stops every daemon and removes everything Secret Vault added:
programs, services, the `vault-<login>` accounts, the `vault` group and the
quick unlock setting. Only the vault files stay, in `/var/lib/vault`
(readable only by root). Installing again picks them up. To delete them for
good as well: `sudo rm -r /var/lib/vault`. Your own copy in
`~/.local/share/vault`, if you had one, stays too.

**Any other 64-bit distribution:** unpack
`secret-vault-<version>-linux-x86_64.tar.gz` and run `./get.sh --from` on
it, or `./install.sh` (programs go into `~/.local`; it asks for `sudo` once to
add you to the `tss` group for TPM unlock; then start the daemon with
`systemctl --user enable --now vaultd`).

The rest of this section builds the programs from source instead.

### 1. Install the build tools

Install Rust from [rustup.rs](https://rustup.rs), then the libraries that the
security key and TPM support need. On Debian or Ubuntu:

```sh
sudo apt-get install git pkg-config libtss2-dev libudev-dev libhidapi-dev libdbus-1-dev
```

On other distributions, install the packages that provide `tss2-esys`,
`libudev` and `hidapi` development files. If you do not want security key or
TPM support at all, you can skip them and build `vaultd` with
`--no-default-features` instead.

For the desktop app and the approval window you also need a desktop session
(X11 or Wayland) with OpenGL.

### 2. Build and install

```sh
git clone https://github.com/nishantnkumar-cell/PasswordVault.git
cd PasswordVault
cargo install --path crates/vaultd
cargo install --path crates/vault-cli
cargo install --path crates/vault-gui            # the desktop app and vault-prompt
cargo install --path crates/vault-native-host    # only if you want browser autofill
cargo install --path crates/vault-gpg            # only for git, pass or mail through gpg (chapter 9)
```

The programs land in `~/.cargo/bin`. `vault-prompt` (the small window that
asks you to approve things) must stay in the same folder as `vaultd`; `cargo
install` takes care of that.

### 3. Start the daemon

To try it out, run it in a terminal:

```sh
vaultd
```

To have it start with your session, install it as a user service:

```sh
mkdir -p ~/.config/systemd/user ~/.local/share/vault ~/.local/state/vault
cp contrib/systemd/vaultd.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user enable --now vaultd
```

The service also locks the daemon's memory so keys never reach swap.

> **Stronger option (Linux only).** `contrib/systemd/vaultd@.service` runs
> `vaultd` as its own system account, `vault-<your login>`, so even
> programs running as you cannot read its memory. Its install steps are at
> the top of the file (`sudo vault-setup-user enable $USER` does most of
> them). In that mode there is no approval window (the daemon has no
> desktop), so you pair programs by proving an unlock method. Programs find
> its socket, `/run/vault/$USER/vaultd.sock`, without any setting.

Now go to [Create your vault](#create-your-vault).

## Windows

### The easy way: the installer

Download and run `SecretVault-Setup-<version>.exe`. "Install for me only"
needs no administrator rights, and vaultd then starts by itself, with no
window, every time you sign in. Follow
[Installing and running on Windows](windows-install.md), then come back to
[Create your vault](#create-your-vault).

The rest of this section builds the programs from source instead.

### 1. Install the build tools

1. Install [Git for Windows](https://git-scm.com/download/win).
2. Install Rust from [rustup.rs](https://rustup.rs). When it asks, let it
   install the Visual Studio "Desktop development with C++" build tools.

### 2. Build

In PowerShell:

```powershell
git clone https://github.com/nishantnkumar-cell/PasswordVault.git
cd PasswordVault
cargo build --release
```

The programs are in `target\release\`: `vaultd.exe`, `vaultw.exe`,
`vault.exe`, `vault-gui.exe`, `vault-prompt.exe` and
`vault-native-host.exe`. Add that
folder to your `PATH`, or run them with their full path.

### 3. Start the daemon

Run `target\release\vaultw.exe`. It starts `vaultd.exe` in the background,
with no window, and writes its messages to
`%LOCALAPPDATA%\vault\state\vaultd.log`. (Running `vaultd.exe` directly
keeps it in a console window instead; closing that window stops it.)

To start it every time you sign in, run this once in PowerShell from the
`PasswordVault` folder. It is the same entry the installer adds:

```powershell
$exe = (Resolve-Path target\release\vaultw.exe).Path
Set-ItemProperty HKCU:\Software\Microsoft\Windows\CurrentVersion\Run "Secret Vault daemon" "`"$exe`""
```

> **Security keys on Windows.** vaultd uses Windows' own security key
> service, so it does not need administrator rights; Windows shows its own
> window for the touch and the PIN. This needs Windows 11 or Windows 10 with
> current updates. TPM slots and quick unlock with Windows Hello work
> without administrator rights too; see [chapter 2](02-unlocking.md).

## macOS

Download `SecretVault-<version>-macos.pkg` from the
[Releases page](https://github.com/nishantnkumar-cell/PasswordVault/releases)
and double-click it. It works on Apple silicon and Intel Macs. The installer
puts **Secret Vault.app** in Applications, the `vault` command in
`/usr/local/bin`, and a launch agent that starts `vaultd` now and at every
sign-in. It asks for your Mac's administrator password. Releases after
`0.2.0-beta.1` are signed and notarized by Apple, so the installer just
opens. An unsigned copy (`0.2.0-beta.1`, or one you built) is stopped the
first time: on macOS 15 and newer, allow it under System Settings > Privacy
& Security > **Open Anyway**; on older versions, right-click it and choose
**Open**.

Without an administrator password, download
`secret-vault-<version>-macos-universal.tar.gz` instead, unpack it, and run
`./install.sh` in it from Terminal: that installs into `~/Applications` and
`~/.local/bin` for your account only.

To build from source instead, install Apple's command line tools
(`xcode-select --install`) and Rust, then run `cargo build --release` and
`contrib/macos/package.sh 0.0.0-local`, and open the `.pkg` it makes.

[Installing and running on macOS](13-macos.md) has every step, Touch ID,
browsers, SSH and the differences from Linux and Windows. Then come back to
[Create your vault](#create-your-vault).

## Create your vault

Do this once, with `vaultd` running. You can use the command line (below)
or the [desktop app](05-desktop-app.md#no-vault-yet-the-setup-wizard), whose
setup wizard walks you through the same steps in a window and then helps you
add a TPM, security key, Windows Hello or Touch ID and connect the browser.

### 1. Choose a master password

```sh
vault init
```

Type a master password of at least 8 characters, twice. Pick a long
passphrase you can remember: it protects everything in the vault. Creating
the vault takes a few seconds on purpose, because the password is stretched
with Argon2id to make guessing slow.

### 2. Write down the recovery code

`vault init` prints a **recovery code** exactly once: 58 letters and
digits in groups of six, like `4K7QZD-M2XH9A-...`. It can unlock the vault on its own, without the password.

- Write it on paper, or store it somewhere offline you trust.
- Do not keep it on the same computer as the vault.
- Anyone who has it can read your vault. If you lose both the password and
  the recovery code, nobody can open the vault, including the developers.

The desktop app's setup can also print a one-page **emergency kit** with the
code and the recovery steps ([chapter 5](05-desktop-app.md)).

The command that ran `vault init` is now paired automatically, and the vault
is unlocked.

### 3. Check that it worked

```sh
vault status
```

```
vault:     unlocked
generation: 1
auto-lock in: 899 s
paired:    yes
```

### 4. Add your first login

```sh
vault add --generate
```

Answer the questions (title, username, website). `--generate` makes a
strong 24-character password for you. Then list your items:

```sh
vault ls
```

The next chapter covers locking, unlocking and adding more ways to unlock.

## Pairing other programs

Every program that talks to `vaultd` must be paired once. `vault init`
pairs the CLI for you. If the CLI ever loses its pairing (for example its
token file was deleted), pair it again:

```sh
vault pair
```

`vaultd` opens a window that names the program asking and what it would be
allowed to do. **Deny** is selected by default; press **Allow** only if you
started that request yourself. **Allow** is grey for the first second or so
after the window has the focus (and again whenever it loses it), so a click
meant for something else, or a program clicking for you, cannot approve it. If you do not answer within a minute, it is
denied. After a denial, new requests are refused for 10 seconds.

![The approval window](images/approval-window.png)

If you have no desktop (for example over SSH), prove an unlock method
instead: `vault pair --password` (or `--fido2`, `--tpm`, `--recovery`).

The browser extension and the desktop app pair the same way; their
chapters show where to click.
