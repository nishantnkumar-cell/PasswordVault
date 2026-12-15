# 11. Versions, downloads and upgrading

This chapter explains how Secret Vault versions are numbered, where to
download a version, how to see which one you have, and how to upgrade to a
newer one without losing anything. The examples use Alex Example's PC.

## How versions are numbered

Every part of Secret Vault (the daemon, the `vault` command, the desktop
app, the browser host, `vault-gpg`, the browser extension and the
installers) carries **one version number**, such as `0.2.0`. They are
released together, so a 0.2.0 installer contains 0.2.0 of everything.

The three numbers are *major.minor.patch*:

- **minor** goes up for a release with new features (0.2.0 → 0.3.0),
- **patch** goes up for a release that only fixes problems (0.2.0 → 0.2.1),
- **major** stays at 0 until the vault has had a security audit.

A version like **`0.2.0-dev.1a2b3c4`** is a **development build**: it was
built from the code on its way to 0.2.0, at commit `1a2b3c4`, and is not a
release. Development builds are for testing. A development build counts as
older than the release with the same number, so installing 0.2.0 over
0.2.0-dev.1a2b3c4 is an upgrade.

A version like **`0.2.0-beta.1`** is a **public beta** of 0.2.0: a
preview published on the Releases page for anyone to try before 0.2.0 is
final (see [Betas](#betas-pre-releases) below). Like a development build, it
counts as older than 0.2.0 itself.

Programs you build yourself from source show the plain version (for example
`0.2.0`), because only the project's build machines add the `-dev` part.

## Which version do I have?

- **Command line**, on any system: `vault --version` (or `vault version`)
  and `vaultd --version`. `vault-native-host --version` and
  `vault-gpg --version` work too.
- **Desktop app**: the version is at the bottom of the sidebar, under
  *Ctrl K finds items and actions*.
- **Windows**: *Settings > Apps > Installed apps* lists **Secret Vault
  0.2.0** with its version.
- **Debian or Ubuntu**: `apt policy secret-vault` or `dpkg -s secret-vault`.
- **Browser extension**: the browser's extensions page shows its version.

## Where to download

### Releases (recommended)

Each release is published on the project's
[Releases page](https://github.com/nishantnkumar-cell/PasswordVault/releases).
No GitHub account is needed. Each release has:

| File | For |
|---|---|
| `SecretVault-Setup-<version>.exe` | Windows 10 (1903 or later) and 11, 64-bit Intel or AMD |
| `SecretVault-Setup-<version>-arm64.exe` | Windows 11 on Arm (Snapdragon and other Arm PCs) |
| `secret-vault_<version>_amd64.deb` | Debian 13, Ubuntu 24.04 and newer: everything in one go, system service included |
| `secret-vault-<version>-x86_64.pkg.tar.zst` | Arch Linux and distributions based on it (`sudo pacman -U`); from 0.2.0-beta.3 on |
| `secret-vault-<version>-linux-x86_64.tar.gz` | Other Linux distributions (64-bit) |
| `SecretVault-<version>-macos.pkg` | macOS 11 and newer, Apple silicon and Intel: the installer ([chapter 13](13-macos.md)) |
| `secret-vault-<version>-macos-universal.tar.gz` | macOS without an administrator password, with `install.sh` |
| `secret-vault-extension-<version>.zip` | The browser extension, to load unpacked |
| `secret-vault-<version>-android.apk` | Android 9 and newer, phones and tablets ([chapter 14](14-phone-apps.md#android)); from 0.2.0-beta.6 on |
| `libwebauthn-<version>.crate`, `pxp-<version>.crate`, `wayland-protocols-plasma-<version>.crate` | Not needed to install: the unchanged source of the LGPL libraries in the Linux programs ([licence](08-troubleshooting.md#licence)); from 0.2.0-beta.3 on |
| `SHA256SUMS.txt` | A fingerprint of every file above, to check a download (below) |
| `SHA256SUMS.txt.sig` | A post-quantum signature over `SHA256SUMS.txt`, to prove it came from this project (below); from the first release after the owner set the signing key |

The release's description is that version's section of the
[release notes](../release-notes.md): what's new and what differs between
systems. The newest full release is always at
<https://github.com/nishantnkumar-cell/PasswordVault/releases/latest>; that
link skips betas, so while only betas exist use the
[Releases page](https://github.com/nishantnkumar-cell/PasswordVault/releases)
itself.

### Betas (pre-releases)

Before a version is final, it can be published as a **public beta**, for
example `0.2.0-beta.1`, then `0.2.0-beta.2` with fixes. On the Releases page
a beta is labelled **Pre-release**, and its description starts with a
warning and lists everything new since the last full release.

- **Who it is for:** anyone who wants to try Secret Vault early and report
  problems. A beta has not had a security audit: try it with test data, do
  not trust it with real secrets yet, and keep a backup of your vault file
  (see [Upgrading](#upgrading)).
- **What you get:** the same files as a full release (the table above),
  named with the beta version, for example `SecretVault-Setup-0.2.0-beta.1.exe`
  or `secret-vault_0.2.0-beta.1_amd64.deb`, plus `SHA256SUMS.txt`.
- **Installing:** exactly as for a full release, on every system:
  [Linux](01-getting-started.md#linux),
  [Windows](windows-install.md) and [macOS](13-macos.md). Windows and macOS
  show the same one-time warning (below).
- **Moving on to the final version:** install it over the beta like any
  upgrade. Your vault, unlock methods and settings stay. On Debian and
  Ubuntu, `apt` knows that `0.2.0-beta.1` comes before `0.2.0`
  (`apt policy secret-vault` shows the beta as `0.2.0~beta.1`).
- **Phones and tablets:** from `0.2.0-beta.6` on, betas include the Android
  app (`secret-vault-<version>-android.apk`); `0.2.0-beta.1` to
  `0.2.0-beta.5` do not, because the release key was not set up yet. The
  iPhone and iPad app is not on the Releases page (it needs a paid Apple
  developer account); see [Phone and tablet apps](14-phone-apps.md).

### Checking a download (optional)

`SHA256SUMS.txt` lists a SHA-256 fingerprint for each file. If the
fingerprint of the file you downloaded matches its line, the file arrived
complete and is the one the release built. Put both files in the same
folder, open a terminal there, and run:

- **Linux:** `sha256sum --ignore-missing -c SHA256SUMS.txt` prints
  `OK` next to each file you downloaded.
- **macOS:** `shasum -a 256 --ignore-missing -c SHA256SUMS.txt` prints `OK`
  the same way.
- **Windows** (PowerShell):
  `Get-FileHash .\SecretVault-Setup-0.2.0.exe` prints a long hash; check it
  is the same as the one on the `SecretVault-Setup-0.2.0.exe` line of
  `SHA256SUMS.txt` (capital or small letters don't matter).

### Checking the signature (optional, recommended)

The fingerprints above come from the same page as the files, so on their
own they show a download arrived intact, not who made it. Releases made
after the project's signing key was set also have `SHA256SUMS.txt.sig`: a
signature over `SHA256SUMS.txt` made with two algorithms at once,
ML-DSA-65 (designed to resist future quantum computers) and Ed25519. Both
must check out, so the signature stays good unless both are broken. The
public key is built into the `vault` program, so a copy of Secret Vault you
already trust can check a new download before you run it.

Put `SHA256SUMS.txt`, `SHA256SUMS.txt.sig` and the downloads in one folder,
open a terminal there, and run (the same on Linux, macOS and Windows):

```sh
vault verify-release SHA256SUMS.txt SHA256SUMS.txt.sig secret-vault_0.3.0_amd64.deb
```

Or, to check every file of the release that is in that folder, use `--all`
instead of file names:

```sh
vault verify-release SHA256SUMS.txt SHA256SUMS.txt.sig --all
```

It prints `Good signature on SHA256SUMS.txt (ML-DSA-65 and Ed25519).`, then
`OK` next to each file it checked, and exits with status 0. With neither file
names nor `--all` it refuses to run, so it never says "good" without
checking a file. Anything else exits with status 1 and says what failed:

- `BAD SIGNATURE`: the checksum file was not signed with the project's key,
  or was changed after signing. Do not install anything from that page.
- `... DOES NOT MATCH the signed checksum`: that file is damaged or was
  changed. Download it again; do not run it.
- `... is not listed in the checksum file`: the file is not part of this
  release (check its name).
- `none of the files ... is in the same folder`: with `--all`, put the
  downloads next to `SHA256SUMS.txt`.
- `lists ... more than once` or `line N of the checksum file`: the checksum
  file is damaged; download it again.
- `this build has no release signing key`: your `vault` was built before the
  key was set, so it cannot check signatures. Use the fingerprints and the
  attestation below instead.

Known limits:

- You need Secret Vault already installed to check a signature, so it helps
  most when upgrading. For a first install, use the attestation below.
- On Windows, `vault` works in PowerShell if you ticked *Add the vault
  command to PATH* during setup; otherwise run it from the install folder,
  for example `& "$env:LOCALAPPDATA\Programs\Secret Vault\vault.exe"`
  ([Installing on Windows](windows-install.md)).
- The Android app's own signature stays Android's classical one (Android
  only accepts EC or RSA there), so check the `.apk` with `vault
  verify-release` on a computer before copying it to the phone.

### Proving where a download came from (optional)

The checksums come from the same page as the files, so they show a download
arrived intact but not who built it. From the release after
`0.2.0-beta.2`, every download also has a **build attestation**: a statement,
signed by GitHub with the identity of the release workflow, that this exact
file was built by this project's workflow from the release's tag. With the
[GitHub CLI](https://cli.github.com/) installed (Linux, macOS and Windows):

```sh
gh attestation verify secret-vault_0.2.0_amd64.deb --repo nishantnkumar-cell/PasswordVault
```

It prints `Verification succeeded` and the workflow that built the file, or
fails if the file was changed or came from somewhere else.

### Rebuilding the Linux downloads yourself (optional)

The Linux `.deb` and `.tar.gz` are **reproducible**: building the release's
source again on the same Ubuntu release with the Rust version named in its
`BUILDINFO.txt` gives exactly the same bytes. Every release build makes them
twice, in different folders with separate caches, and stops if the two
differ. `BUILDINFO.txt` in each release names the commit, the Rust version
and the time stamp used. To check a release yourself, use the same Ubuntu
release that `BUILDINFO.txt` names (other systems have other compilers and give
different bytes). From a clone of the repository:

```sh
git fetch --tags
contrib/release/verify-reproducible.sh v0.2.0
```

It downloads the release's checksums, signature and Linux files, builds the
tag's source, checks the signature with the `vault` it just built (it never
runs a downloaded program), and prints `REPRODUCED` or `DIFFERENT` for each
file. Install the build packages first (`libtss2-dev libudev-dev
libhidapi-dev libdbus-1-dev pkg-config dpkg-dev`). The project's builds run
on Ubuntu; another distribution's linker can give different bytes. The
Windows, macOS, Arch and phone downloads, and the `.crate` sources of the
LGPL libraries, are signed but not compared yet.

### Warnings the first time you open a download

The Windows installer is not signed with a paid code-signing certificate
yet, so Windows doesn't know who made it and warns once. This is expected.
The macOS downloads are signed and notarized by Apple from the release
after `0.2.0-beta.1`, so a Mac opens them without a warning.

- **Windows:** "Windows protected your PC" (SmartScreen). Click **More
  info**, then **Run anyway**. See [Installing on Windows](windows-install.md).
- **macOS, only for `0.2.0-beta.1` or a copy you built:** on macOS 15 and
  newer, "SecretVault-…pkg Not Opened". Click **Done**, open System
  Settings > Privacy & Security, scroll down and click **Open Anyway**. On
  macOS 11 to 14, right-click the `.pkg` and choose **Open**.
  See [chapter 13](13-macos.md).
- **Linux:** no warning. `apt` and `install.sh` install the files as they are.
- **Android:** the phone asks once whether your browser or file manager may
  install apps, and Google Play Protect may say it doesn't recognise the
  developer. See [Install the Android app](14-phone-apps.md#android).
- **Browsers** may say the file "isn't commonly downloaded". Choose **Keep**
  (Edge: **…** > **Keep**; Chrome: **Keep anyway**).

### Development builds

Every change to the code also builds all of these files. To try one before
it is released:

1. Sign in to GitHub (development downloads need an account).
2. Open the project's
   [Actions tab](https://github.com/nishantnkumar-cell/PasswordVault/actions/workflows/ci.yml?query=branch%3Amain)
   and click the newest run with a green tick.
3. Under **Artifacts** at the bottom, download **windows-installer**
   (or **windows-installer-arm64**), **linux-packages**, **macos-package** or **browser-extension**. Each is a
   zip containing the files above, with a `-dev` version.

Development downloads are kept for 90 days.

## Upgrading

Upgrading keeps **everything you have**: the vault file, your unlock
methods, paired apps and browsers, sync settings and the start-at-sign-in
choice. The vault file lives apart from the programs (for example
`%LOCALAPPDATA%\vault\` on Windows and `~/.local/share/vault/` on Linux), so
replacing the programs never touches it. The vault locks during the
upgrade; unlock it again afterwards.

Before a big upgrade, it is still a good idea to keep a copy of the vault
file (see [Troubleshooting, backups and safety tips](08-troubleshooting.md)).

### Windows

1. Download the newer `SecretVault-Setup-<version>.exe`.
2. Run it. It finds the installed version and installs into the same folder,
   in the same mode ("for me only" or "for all users"), with the same
   choices as before, so it doesn't ask those questions again. An all-users
   install asks for an administrator, as it did the first time.
3. The **Ready to install** page says *Upgrade Secret Vault from 0.2.0 to
   0.3.0*. Click **Install**.
4. The installer closes the desktop app and vaultd, replaces the programs
   and starts vaultd again. Click **Finish**.

If the installer is **older** than what is installed, it asks first
("Secret Vault 0.3.0 is installed, which is newer than this installer"),
with **No** as the default. An older version may not be able to open a
vault that a newer one has saved, so only say yes if you know why you're
going back.

### Debian and Ubuntu (.deb)

```sh
sudo apt install ./secret-vault_0.3.0_amd64.deb
```

apt replaces the older package in place and restarts every running
`vaultd@<login>` on the new version, so each vault is locked until its
owner unlocks it again. Upgrading from a package older than 0.2.0-beta.3
also sets up the system service for you, and gives each person who had a
`vaultd@` their own `vault-<login>` account in place of the shared `vault`
one (you can then remove the old account with `sudo userdel vault`). If you
used the per-user service (`systemctl --user`) before, your vault is copied
to the system service and the per-user service is turned off.

apt also refuses to install an older package over a newer one unless you
ask it to (`--allow-downgrades`).

### Arch Linux (.pkg.tar.zst)

```sh
sudo pacman -U secret-vault-0.3.0-x86_64.pkg.tar.zst
```

pacman replaces the older package and restarts running daemons, as apt
does above. The version inside has no hyphen (`0.2.0beta.3` for
`0.2.0-beta.3`), so pacman sorts a beta before the release it leads to.

### Other Linux (.tar.gz)

```sh
tar -xzf secret-vault-0.3.0-linux-x86_64.tar.gz
cd secret-vault-0.3.0-linux-x86_64
./install.sh
```

`install.sh` installs into `~/.local` for you alone (it asks for `sudo` once, only to add you to the `tss` group for TPM unlock). The first
time it installs the programs, the systemd user service and the desktop
entry. Run it again from a newer archive and it replaces the programs and
restarts vaultd if it is running. It asks first before installing an older
version over a newer one.

The first time, start the daemon with `systemctl --user enable --now vaultd`
and make sure `~/.local/bin` is on your `PATH`.

### From source

```sh
git pull
cargo install --path crates/vaultd   # and the other crates you installed
systemctl --user restart vaultd      # Linux
```

### The browser extension

Load the new `secret-vault-extension-<version>.zip` the same way as the
first time (unpack it over the old folder, then click **Reload** on the
browser's extensions page). It keeps its pairing.

## Differences between systems

| | Windows | Linux | macOS |
|---|---|---|---|
| Release download | Installer (`.exe`) | `.deb`, or `.tar.gz` with `install.sh` | Installer (`.pkg`), or `.tar.gz` with `install.sh` ([chapter 13](13-macos.md)) |
| Upgrade | Run the newer installer | `apt install ./new.deb`, or `./install.sh` from the new archive | Open the newer `.pkg`, or `./install.sh` from the new archive |
| Daemon restarted for you | Yes | `.tar.gz`: yes; `.deb`: run `systemctl --user restart vaultd` | Yes |
| Older over newer | Asks first (default No) | apt refuses; `install.sh` asks first | `.pkg` refuses; `install.sh` asks first |
| Administrator rights | Only for an all-users install | `sudo` for the `.deb`; none for the `.tar.gz` | For the `.pkg`; none for the `.tar.gz` |
| Warning on first open | SmartScreen: **More info** > **Run anyway** | None | None from the release after `0.2.0-beta.1` (signed and notarized); **Open Anyway** in Privacy & Security for older or self-built copies |

## For maintainers: making a release

Releases are made from `main` with two scripts in `contrib/release/`.
Nothing is published until the tag is pushed.

1. Check that `## Unreleased` in `docs/release-notes.md` describes
   everything in the release.
2. Run `contrib/release/release.sh`. It renames `## Unreleased` to
   `## 0.2.0 (date)`, commits that as *Release 0.2.0* and tags it `v0.2.0`.
   Then it moves `main` on to the next minor version (0.3.0) with a new,
   empty `## Unreleased`. For a fix release next, pass
   `--next 0.2.1` instead.
3. Push both: `git push origin main v0.2.0`.
4. The **Release** workflow builds every package from the tag, checks that
   the tag matches the version in `Cargo.toml` and that all six downloads
   were built, adds `SHA256SUMS.txt` and its signature `SHA256SUMS.txt.sig`
   (when the RELEASE_SIGNING_SEED secret of the `release` environment is
   set, see
   [contrib/release/README.md](../../contrib/release/README.md); otherwise
   the run shows a warning), and publishes them on the Releases
   page with that version's release notes. It takes about 20 minutes; follow
   it on the [Actions tab](https://github.com/nishantnkumar-cell/PasswordVault/actions/workflows/release.yml).
   Anyone can download a release without a GitHub account, because the
   repository is public.

### Publishing a beta

A beta is published from `main` without changing the version in
`Cargo.toml` or the release notes. With `main` at 0.2.0:

1. Check that `## Unreleased` in `docs/release-notes.md` describes what is
   in the beta: it becomes the beta's description.
2. Tag the commit and push the tag:
   `git tag -a v0.2.0-beta.1 -m "Secret Vault 0.2.0 beta 1"` then
   `git push origin v0.2.0-beta.1`.
3. The **Release** workflow builds and checks everything as for a full
   release and publishes it marked **Pre-release**, titled
   *Secret Vault 0.2.0-beta.1 (public beta)*.

The tag must be the version in `Cargo.toml` followed by `-beta.N` (or
`-alpha.N`, `-rc.N`); any other tag fails the workflow before anything is
published. Each further beta takes the next number (`-beta.3` after
`-beta.2`). When 0.2.0 is ready, release it with
`release.sh` as above.

If the workflow fails, nothing is published. A failure that looks like a
hiccup (a download timeout, a test that passes on `main`) usually goes away
with **Re-run failed jobs** on the run's page. If it fails for a real reason,
fix it on `main` and release the fix as the next patch version (0.2.1).
Once a release is published, never move or reuse its tag.

### Signing the installers (optional, costs money)

Unsigned installers work, but Windows and macOS warn once (see above).
Signing removes the warnings. macOS signing is set up: CI signs and
notarizes with the project's Apple Developer ID whenever its secrets are
set ([apple-account.md](../apple-account.md)); Windows is not signed yet.

| | What it takes | Rough cost |
|---|---|---|
| macOS (done) | Apple Developer Program: a Developer ID certificate and notarization. Steps in [macos-signing.md](../macos-signing.md). The same membership puts the iPhone app in TestFlight. | USD 99 a year |
| Windows | A code-signing certificate. Microsoft's Azure Artifact Signing (formerly Trusted Signing) is the cheapest, if your country and account type are eligible; otherwise an OV certificate from a certificate authority, delivered on a hardware token or cloud HSM. | About USD 10 a month (Azure), or roughly USD 200 to 400 a year (OV certificate) |
| Linux | Nothing needed. | Free |

On Windows, even a signed installer can show SmartScreen for a while until
enough people have downloaded it; the warning fades as the file builds a
reputation. Check current prices and eligibility before buying: they change.

`contrib/release/bump.sh X.Y.Z` changes the version on its own, and
`contrib/release/version.sh` prints it. CI fails if the extension's
version and `Cargo.toml` disagree.
