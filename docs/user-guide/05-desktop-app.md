# 5. Desktop app

The desktop app (`vault-gui`) does day-to-day vault work in a window:
create the vault, unlock it, find, copy, add and edit logins, generate
passwords, import, and manage unlock methods. It is a window onto `vaultd`
like the CLI: it never opens the vault file itself and holds no keys.

| | Linux | Windows | macOS |
|---|---|---|---|
| Desktop app | Yes (X11 or Wayland, OpenGL) | Yes | Yes (macOS 11 or newer) |
| Copied secrets kept out of clipboard history and cloud clipboard | Yes in KDE Plasma's clipboard history and others that honour its hint; other clipboard managers may keep them | Yes | Yes (clipboard managers skip them, and they stay off Universal Clipboard) |

The app makes, imports and exports SSH and OpenPGP keys, and encrypts,
decrypts, signs and verifies with OpenPGP keys
([Encrypt and sign](#encrypt-and-sign)). Some things are only in the
command line: pointing ssh and git at the vault's agent and the gpg
shim ([chapters 6](06-ssh-and-git.md), [7](07-openpgp.md) and
[9](09-gpg-programs.md)), revoking unlock methods with key rotation, and
finding items for a website.

For a tour of the window (sidebar, item list, details), the **Ctrl K**
command palette and keyboard shortcuts, with screenshots, see
[The desktop window and command palette](desktop-window-and-palette.md).
This chapter covers setting up the app and each task step by step.

## Start it

`vaultd` must be running ([chapter 1](01-getting-started.md)).

- **Linux:** run `vault-gui`. To put it in your applications menu with its
  icon, from the source folder:

  1. Make sure `vault-gui` is on your `PATH`.
  2. Copy the menu entry:
     `cp contrib/desktop/dev.passwordvault.app.desktop ~/.local/share/applications/`
  3. Copy the icons:
     `mkdir -p ~/.local/share/icons && cp -r contrib/icons/hicolor ~/.local/share/icons/`
  4. If the menu still shows a blank icon, refresh the cache with
     `gtk-update-icon-cache -f -t ~/.local/share/icons/hicolor` (the command
     may be missing on some desktops; then sign out and back in).

  **Secret Vault** then appears in the applications menu with a red keyhole
  icon. To keep it in the dock or panel, open it and choose *Pin* or *Add to
  favorites* from its right-click menu.
- **Windows:** the installer adds **Secret Vault** to the Start menu (see
  [Installing and running on Windows](windows-install.md)). From a source
  build, run `target\release\vault-gui.exe` and pin it to Start or the
  taskbar from its right-click menu. The icon is built into the program, so
  there is nothing to copy.

![The Secret Vault icon from 256 down to 16 px, and the macOS version, on light and dark backgrounds](images/app-icon.png)

The icon is a white keyhole on a red tile. Below 48 px it draws a bigger
keyhole with no ring, so it stays readable in the tray and title bar.

| | Linux | Windows | macOS |
|---|---|---|---|
| Window and taskbar icon | Yes. On Wayland the dock reads it from the menu entry, so do steps 2 and 3 above | Yes, built into the program | Yes, from the app bundle ([chapter 13](13-macos.md)) |
| Menu entry icon | After steps 2 and 3 above | Yes, from the installer | Yes, in Launchpad and the Dock |

If the app says it cannot reach `vaultd`, start the daemon
(`systemctl --user start vaultd` on Linux; on Windows run `vaultw.exe`, or sign out and back in) and
press **Try again**.

## First run

### No vault yet: the setup wizard

The first time you open the app with no vault, a setup wizard walks you
through everything a new vault needs. The steps are listed down the left
side of the card: **Password**, **Recovery code**, **Unlock methods**,
**Browser**, **Finish**. Finished steps get a green tick and the current one
is blue, with "Step 2 of 4" above each page's title. Each page has **Back**
at the bottom left and the button to go on at the bottom right. Only the
first two steps are required; you can skip the rest and come back to them
later. In a narrow window (under about 750 points wide) the step list
folds into dots across the top.

![The welcome screen of the setup wizard](images/setup-1-welcome.png)

**Welcome.** Choose **Create a new vault**. If you already use Secret Vault
on another computer and sync it through OneDrive, Google Drive or Dropbox,
choose **I already use Secret Vault on another device** instead (see
[Join a synced vault](#join-a-synced-vault) below).

**1. Master password.** Type a master password of at least 8 characters and
repeat it. The bar under the first box shows how strong it looks: aim for
**Strong**. "They match" appears under the second box once both are the
same. Four or five random words (for example *orbit lantern velvet
canyon*, but not that one) are easy to remember and hard to guess. Nobody
can reset this password, so press **Create vault** only when you are sure
you will remember it. Creating the vault takes a few seconds.

![Choosing the master password](images/setup-2-password.png)

**2. Recovery code.** The app shows the vault's **recovery code** once, in
boxes, one group of characters each, so it's easy to copy onto paper. It
opens the vault on its own if you forget your password or lose your other
methods, so:

- write it on paper or print it, and keep it away from the computer;
- do not save it in a file, a screenshot or a photo on this computer.

**Copy recovery code** puts it on the clipboard for 30 seconds, for example
to paste it into another password manager.

**Print an emergency kit page** opens a one-page sheet in your browser with
the code, the steps to use it and where the vault file lives on Linux,
Windows and macOS, ready to print and put in a drawer or safe. The page is
written to the temporary folder (readable only by you) and deleted again
90 seconds later, so print it right away. It exists only here, at setup:
the code is not shown again. (The screenshot below was taken before this
button was added.)

Tick **I've written down my recovery code and put it somewhere safe**, then
press **Continue**. You can't go on until the box is ticked.

![The recovery code step](images/setup-3-recovery.png)

**3. Unlock methods (optional).** Add quicker or stronger ways to unlock.
Press **Set up** next to one, fill in its options and press **Add** (or
**Turn on**). You don't type your password again: the wizard uses the one
from step 1. Each method has an icon (chip, security key, Windows Hello or Touch ID)
that turns green, with **Added**, once you have added it.

| Method | What it does | Linux | Windows | macOS |
|---|---|---|---|---|
| Windows Hello, or Touch ID on a Mac | After a password unlock, your face, fingerprint or Windows PIN (on a Mac: fingerprint, Apple Watch or login password) re-opens the vault for 8 hours, until the computer restarts | No | Yes, if Windows Hello is set up | Yes (Touch ID) |
| This computer's TPM chip | Unlocking needs your password *and* this computer, so a copied vault file is useless elsewhere. Optional PIN | Yes, if the computer has a TPM 2.0 you may use | Yes | No (no TPM) |
| Security key | Unlocking needs your password and a touch on a FIDO2 key (YubiKey, Nitrokey, Titan) | Yes | Yes; Windows shows its own window for the touch and PIN | Yes |

On Windows, if your security key has a PIN, tick **Also ask for the key's
PIN every time**. Windows always checks that PIN, so a touch-only method
can't work with such a key.

Press **Continue** (or **Skip for now** if you added nothing). Everything
here can also be done later on the **Unlock methods** page.

![Adding a security key in the wizard](images/setup-5-key.png)

**4. Browser (optional, Linux and Windows).** Connect the browser
extension so it can fill your logins:

1. Load the extension in Chrome, Edge or Firefox (it is not in the stores
   yet; see [Browser autofill](04-browser-autofill.md#1-load-the-extension)).
2. Copy the extension's ID from its card on `chrome://extensions` or
   `edge://extensions` (32 letters, a to p) into **Chrome or Edge extension
   ID**. Tick **I also use Firefox** if you do. Press **Register**. The app
   runs `vault-native-host --install` for you; it must sit next to the app,
   as the installer puts it. When it is done you see **Registered with your
   browsers**.
3. In the browser, click the Secret Vault icon, then **Connect**, and press
   **Allow** in the window that opens.

On macOS the steps are the same; the extension works in Chrome, Edge and
Firefox, not in Safari.

![Connecting the browser](images/setup-7-browser.png)

**5. Finish.** A summary card shows what you set up, with an empty circle
next to anything you skipped. Press **Open my vault**, or **Import passwords**
to bring in logins from Bitwarden or a browser's password export
([Import](#import)).

![The summary at the end](images/setup-8-done.png)

Good to know:

- The app is paired with the vault as soon as it is created, and the vault
  stays unlocked through the wizard.
- If the vault locks during the wizard (for example after 15 idle minutes),
  the wizard ends; unlock and finish the optional steps from **Unlock
  methods** instead.
- If you close the app half-way, the vault is already made. Next time the
  app shows the normal lock screen.

### Join a synced vault

On the welcome screen choose **I already use Secret Vault on another
device**. With cloud sync, paste the join link from your other device under
**With cloud sync** and press **Join with the link** ([chapter
15](15-cloud-sync.md#step-4-add-your-other-computers)). With folder sync,
type the path of the vault file in your synced folder (for example
`C:\Users\alex\OneDrive\vault.svault`) under **With a synced folder** and
press **Join**. Then pair the app with the master password you already use.

### A vault already exists

The app has to be paired with the vault once. Choose one:

- **Ask for approval:** press it, and allow the request in the window
  `vaultd` opens. Nothing to type.
- **Prove an unlock method:** pick Password, Security key, TPM or Recovery
  code, fill it in and press **Pair**. This also unlocks the vault.

The app keeps its own pairing, separate from the CLI's and the browser's.

## Unlock and lock

In the **Unlock with** list pick Password, Security key, This device (TPM)
or Recovery code, fill in what it asks and press **Unlock** (or Enter).

In the **Recovery code** box, paste the code or type it. The dashes are
added for you, small letters become capitals and spaces do not matter, and
the line under the box counts to 58 characters. The code is shown as you
enter it so you can check it; press **Hide** if someone can see your
screen. For a security key, touch it when it
blinks. On Linux, type the key's PIN in **PIN (if set)** if the method
asks for it. On Windows there is no PIN box for a security key: Windows
opens its own window for the touch and, if needed, the PIN.

**Windows Hello (Windows).** With quick unlock turned on (see *Unlock
methods* below), the lock screen shows an **Unlock with Windows Hello**
button above the list for a while after each unlock with your password.
Press it and confirm with your face, fingerprint or Windows PIN in the
Windows Security window. When the time is up, or after a restart, the
button disappears and the password is needed again.
[Chapter 2](02-unlocking.md#quick-unlock-with-windows-hello-windows)
explains the details.

While the vault is unlocked, the app's icon at the top left (the white
keyhole) is green. On the lock screen it is red, like the app icon.

Lock with the **Lock** button at the top right (next to the time left
before the vault locks by itself) or **Ctrl+L**. The vault also locks when idle,
when the screen locks or the computer sleeps, or when another program locks
it; the app follows within two seconds and forgets everything it showed.

## Items

The middle column lists your items. Select an item to see it on the right.
Across the top of the window are the search bar, the blue **New** button
and **Lock**; they stay there on every page.

![The window with Logins open and the search bar limited to it](images/desktop-top-bar.png)

### Browse by category

The sidebar's top group picks which items the middle column shows:

| Sidebar entry | Shows |
| --- | --- |
| **All items** | Everything |
| **Logins** | Website and app logins (not keys) |
| **Secure notes** | Notes |
| **Cards** | Payment cards |
| **Identities** | Names and addresses for filling forms |
| **One-time codes** | Logins with a two-factor code set up |
| **SSH and PGP keys** | Keys only |

1. Click an entry in the sidebar. It turns white with a blue icon, and
   the heading of the middle column changes to match, for example
   **Secure notes**, with the number of items in it on the right.
2. The list shows only that kind of item.
3. If the category is empty, the list says so ("No secure notes yet.")
   and points you to the **New** button at the top.
4. If an item was open on the right and it isn't in the new category, it
   closes, so the right side shows "Pick an item on the left". A form you
   are filling in (a new or edited item, or a new key) stays open until
   you save or cancel it.

### Search

Type in the **search bar at the top** to filter by title, username or
website. While a category is open, search stays inside it: a small blue
tag such as **in Logins ×** at the start of the bar says so. Click the ×,
or **Search all items** under an empty result, to search everything.
Typing in the bar from **Generator**, **Import**, **Unlock methods** or
**Sync** takes you back to the item list. Opening an item from the
**Ctrl K** palette switches to **All items** when the item is in another
category, so you can see it in the list.

### Add an item: the New button

The blue button at the top right is named for what it makes in the open
category:

| Open category | Button |
| --- | --- |
| **All items** | **New item ▾**, a menu of every kind: Login, Secure note, Card, Identity, One-time code, SSH key, OpenPGP key |
| **Logins** | **New login** |
| **One-time codes** | **Add code** (see [Add a one-time code](#add-a-one-time-code)) |
| **Secure notes** | **New secure note** |
| **Cards** | **New card** |
| **Identities** | **New identity** |
| **SSH and PGP keys** | **New SSH key**, with a **▾** beside it for **New OpenPGP key** |

![The New item menu in All items](images/new-item-menu.png)

A one-time code isn't an item of its own: it's kept on a login. **Add code**
puts it on a new login or one you have; you can also edit a login and paste
the setup key into its **One-time codes** box.

### Add a one-time code

Use this when a site asks you to set up an authenticator app for two-step
sign-in (also called 2-step verification or 2FA).

![The Add a one-time code form](images/desktop-add-code.png)

1. On the website, turn on two-step sign-in with an authenticator app. It
   shows a QR code, usually with a link such as "Can't scan it?" that shows
   a setup key instead.
2. In Secret Vault, click **One-time codes** in the sidebar, then **Add
   code** at the top right. (From **All items**: **New item ▾ > One-time
   code**. From anywhere: Ctrl K, then **Add a one-time code**.)
3. Give it the code in one of three ways:
   - **Paste the setup key** (or an `otpauth://` link) into **Setup key**.
     The key is hidden as you type; the eye button shows it so you can
     check it.
   - **Read the QR code from a screenshot.** Take a screenshot of the QR
     code (see the table below), then click **Browse…** under **Or a QR
     image** and pick it: the code is read straight away. You can also
     type the image's path and click **Read QR code** (or press Enter).
   - **Drag the screenshot onto the window** while the form is open. The
     form says "Drop the image to read its QR code" while you hold it
     over the window.
4. Under the form, **Current code** shows the code now and how many
   seconds it has left. Type it into the website to finish turning on
   two-step sign-in. If the box says it isn't a setup key, copy it again.
5. **Put it on**: keep **A new login** and fill in **Title** (the site's
   name) and **Username**, or pick the login you already have for that
   site. Only logins without a code are listed. When the QR code names the
   site, the title and username are filled in for you, and if exactly one
   of your logins matches that name or web address, it is picked.
6. Click **Add code**. The vault opens the login with its code, and the
   code shows in **One-time codes**. Delete the screenshot now: anyone who
   has it can make your codes.

| | Linux | Windows | macOS |
| --- | --- | --- | --- |
| Take a screenshot of the QR code | Print Screen, or the Screenshot app (GNOME saves to `~/Pictures/Screenshots`) | Win + Shift + S, then click the notification and save it, or Print Screen in Windows 11 (saves to `Pictures\Screenshots`) | Cmd + Shift + 4 and drag over the code (saves to the Desktop) |
| Drag the image onto the window | X11 desktops; on Wayland desktops, type the path instead | Yes | Yes |
| Example path | `~/Pictures/Screenshots/qr.png` | `C:\Users\you\Pictures\Screenshots\qr.png` | `~/Desktop/qr.png` |

The app reads PNG, JPEG, GIF and BMP images. If it says "no QR code found",
crop the screenshot closer to the code or paste the setup key instead. A
Google Authenticator "Transfer accounts" code isn't supported yet. To
replace a login's code, edit the login and paste the new key into **One-time
codes**.

- Each value has its own copy button, such as **Copy username**, **Copy
  password**, **Copy number** or **Copy code** (when the item has a
  one-time code). **Show** reveals secret values in place; **Hide** covers
  them again.
- A **secure note's** text stays hidden until you press **Show**; **Copy
  note** copies it without showing it.
- **Edit** opens the form. **Delete** opens a small **Move to the trash?**
  window over the app. Press **Yes, delete** to move the item to **Trash**
  (sidebar, under Tools), or **Cancel** (or Esc, or a click outside the
  window) to keep it. In Trash, **Restore** brings it back for 30 days and
  **Delete for good** or **Empty the trash** removes it at once.

  ![Delete asks first, in a window of its own](images/desktop-delete-confirm.png)

### SSH and PGP keys

![An SSH key's details](images/desktop-5-key.png)

Keys you made in the app, or made or imported with `vault ssh` or
`vault pgp` ([chapter 6](06-ssh-and-git.md), [chapter 7](07-openpgp.md)),
are listed with a **Key** tag. Selecting one shows:

- **Key**: the type and fingerprint (for OpenPGP, also the name and email
  it was made for). Compare the fingerprint with what a server or a friend
  shows you.
- **Public key**: the line to paste into a server's `authorized_keys` or
  GitHub. **Copy public key** copies it. For an OpenPGP key it copies the
  armored block (`-----BEGIN PGP PUBLIC KEY BLOCK-----`) to send to people
  or upload to a key server. The public key is not secret.
- **Ask before each use**: when ticked (the default), `vaultd` opens a
  window to approve every signature or decryption with this key. Untick it
  only for a key a program must use unattended, such as a deploy key;
  then any program you run can use it while the vault is unlocked.

The private key itself is never shown in the app. To move it elsewhere,
use `vault ssh export` or `vault pgp export`, which ask you to prove an
unlock method again. Keys have no websites, so there is no autofill box.

### Make a new key

The key is made inside `vaultd`, the vault's background service. Its
private half goes straight into the vault and never reaches the app, the
screen or a file. You need the vault unlocked.

**An SSH key**, to log in to servers and git hosts or to sign git commits:

![The New SSH key form](images/desktop-8-new-ssh-key.png)

1. Open **SSH and PGP keys** in the sidebar and press **New SSH key** at
   the top right, or choose **SSH key** from **New item ▾** in All items
   (or press Ctrl K and run **New SSH key**).

   ![The New SSH key button with its menu open](images/new-key-button.png)

2. **Title**: what the key is for, such as "Laptop", "GitHub" or "Backup
   server". Use one key per computer or service, so you can remove one
   without touching the others.
3. **Kind of key**: keep **Ed25519**. Choose **ECDSA P-256** only for an
   old server or a device that refuses Ed25519. RSA keys can't be made or
   imported.
4. **Ask before each use** is ticked: each time a program wants to use the
   key, a window asks you first. Untick it only for a key that a script or
   service must use with nobody at the screen. You can change it later on
   the key's page.
5. Press **Make key**. The new key opens. Press **Copy public key** and
   paste the line into the server's `~/.ssh/authorized_keys` or GitHub's
   **Settings → SSH and GPG keys**. Then point `ssh` at the vault
   ([chapter 6, step 3](06-ssh-and-git.md#3-point-your-shell-at-the-vaults-agent)).

**An OpenPGP key**, to encrypt and sign files and email, or sign git
commits:

![The New OpenPGP key form](images/desktop-9-new-pgp-key.png)

1. In **SSH and PGP keys**, press the **▾** next to **New SSH key** and
   choose **New OpenPGP key**, or choose **OpenPGP key** from **New item ▾**
   in All items (or Ctrl K, **New OpenPGP key**).
2. **Name**: the name people will see on the key, such as "Alex Example".
3. **Email**: the address the key is for, such as alex@example.com.
   Optional, but mail programs and git find your key by it.
4. **Title**: the key's name in your vault and in `vault pgp` commands.
   Leave it empty to use the name.
5. **Kind of key**:
   - **Post-quantum** (recommended, picked for you): safe against future
     quantum computers, for secrets that must stay secret for many years.
     GnuPG 2.4 and many mail programs can't read it yet.
   - **Classic (not quantum-safe)**: works with GnuPG, Thunderbird and every
     current OpenPGP program. While it is picked, the form warns that
     messages encrypted to the key could be read by a future quantum
     computer. Use it only for people whose software can't use post-quantum
     keys. See [Which kind of key](07-openpgp.md#which-kind-of-key).
6. **Ask before each use**, as for SSH keys.
7. Press **Make key**, then **Copy public key** and send the block to the
   people who will write to you, or publish it.

If something is missing, the form says so in red at the top (for
example "Type the name the key is for." or "That email address doesn't
look right.") and nothing is made. **Cancel** closes the form.

Importing an existing key and exporting a key's private half still use the
command line (`vault ssh import`/`export`, `vault pgp import`/`export`), as
do encrypting, decrypting and signing.

Platforms: making keys works the same on Linux and Windows. On Windows the
vault's SSH agent is a named pipe, which the built-in OpenSSH client uses
([chapter 6](06-ssh-and-git.md)). On macOS it works as on Linux.

The **New** button at the top right (see
[Add an item](#add-an-item-the-new-button)) opens an empty form for the
kind you choose. A login's form:

1. **Title** (required), **Username**.
2. **Password**: type it, or press **Generate** to make one with the
   Generator's settings.
3. **Websites**: type the address, then choose **This site only** (exact
   origin, the safe default) or **Whole domain** (all `https` subdomains).
   Tick **Allow http** only for an old site that has no `https`. **Add
   website** adds another address; **Remove** deletes one. See
   [Websites and matching](03-items.md#websites-and-matching).
4. **One-time codes**: paste the secret or the `otpauth://` link from the
   site's QR code. An invalid secret is refused with a message.
5. **Notes**, then **Save**.

A **card** has **Name on card**, **Card number**, **Expires** (`MM/YY`),
**Security code** and **PIN**. A number that fails the card checksum shows
a warning but can still be saved. An **identity** has a title such as Mr
or Dr, first, middle and last name, company, email, phone, three address
lines, city, state or region, postcode and country. A **secure note** has
only a title and notes.

Every kind has **Custom fields**: **Add field** adds a row with a **Name**,
a **Value** and a **Hidden** tick box that treats the value like a
password. **Remove** deletes a row. See [Item types](03-items.md#item-types).

### Import a key you already have

Use this when you already have an SSH key (for example `~/.ssh/id_ed25519`)
or an OpenPGP key from GnuPG, and you want the vault to hold it from now on.

![The key menu with Import SSH key and Import OpenPGP key](images/desktop-key-menu.png)

1. Click **SSH and PGP keys** in the sidebar.
2. Click the small **▾** next to **New SSH key** at the top right. Choose
   **Import SSH key** or **Import OpenPGP key**. (In All items, the same
   entries are in the **New item** menu.)
3. Click **Browse…** next to **Key file** and pick the key file, or type
   where it is, such as `~/.ssh/id_ed25519` or `~/secret-key.asc`. Files in
   `~/.ssh` are hidden in some file windows: press Ctrl H (Linux) or
   Cmd Shift . (macOS) there to show them, or type the path. You can paste
   the key into **Or paste it** instead.
   - To get an OpenPGP key out of GnuPG, run
     `gpg --export-secret-keys --armor alex@example.com > ~/secret-key.asc`.
4. **Title** is the key's name in the vault. If you leave it empty, the
   file's name is used (for example "id_ed25519").
5. Leave **Ask before each use** ticked unless a program must use the key
   without you there.
6. Press **Import key**. If the key has a passphrase, a **Passphrase** box
   appears. Type the passphrase and press **Import key** again.

![The Import an OpenPGP key form](images/desktop-import-key.png)

The vault now has its own copy, without a passphrase, protected by the
vault's encryption. Delete the old key file once nothing else needs it.
RSA, DSA and ElGamal keys can't be imported: make a new Ed25519 key
instead.

### Export a private key

You rarely need this. vaultd signs and decrypts for you, so programs never
see the private key. Export a key only to move it to a computer that
doesn't have this vault, or to keep an offline backup.

1. Open the key in **SSH and PGP keys**.
2. Press **Export private key** at the bottom.
3. Prove it's you once more, even though the vault is open. Pick one of
   your unlock methods (only the ones this vault has are shown), fill it in
   and press **Export**. With a security key, touch it when it blinks.

   ![Proving it's you before an export](images/desktop-export-prove.png)

4. The key is ready. It is hidden until you press **Show**.
   - **Copy private key** puts it on the clipboard for 30 seconds.
   - Or choose where to save it: click **Browse…** next to **Save to** and
     pick a folder and name, or type one (for example `~/.ssh/id_ed25519`
     for an SSH key, or `~/secret-key.asc` for an OpenPGP key). Then press
     **Save key file**. The app won't replace an existing file, even if the
     file window asked whether to.

   ![The exported key, ready to copy or save](images/desktop-export-done.png)

5. Press **Done**. Locking the vault also clears it from the window.

The exported key has **no passphrase**. Anyone who gets the file can sign
and decrypt as you. Keep it somewhere you trust, and delete copies you
don't need.

| | Linux | Windows | macOS |
|---|---|---|---|
| Saved key file | Readable only by you (600) | Gets the folder's permissions: save inside your user folder | Readable only by you (600) |
| Proving with a security key | PIN typed in the app | Windows asks for the touch and PIN | PIN typed in the app |
| Proving with "This device" | TPM chip | TPM chip | Not available |

### Clipboard

A copied value (username, password, code, card number and so on) is cleared from the clipboard after
30 seconds, when the vault locks and when the app closes, unless you have
copied something else since. On Windows it is also kept out of the
clipboard history (Win+V) and cloud clipboard sync. On Linux it carries the
hint KDE Plasma's clipboard history uses to skip passwords; other clipboard
managers may ignore it. Ctrl+C in a text box or on selected text is cleared
the same way, and selected text is not offered to a middle-click paste. On a
Mac it is marked
so clipboard history apps (Maccy, Paste, Raycast and others) skip it, and
it stays on this Mac: Universal Clipboard does not pass it to your iPhone,
iPad or other Macs. Ordinary text you copy elsewhere still goes to them as
usual.

### Screenshots and screen sharing (Windows)

On Windows the app and its approval window are left out of screenshots,
screen recordings and screen sharing (Teams, Zoom, Snipping Tool, Win +
Shift + S, the Xbox Game Bar). People watching your shared screen see an
empty space, or a black box on Windows 10 older than version 2004, where
the window is, so a password you show by mistake does not reach them.
You see the window as usual.

To take a screenshot of the app on purpose, for example to report a
problem, start it with screen capture allowed: in PowerShell,

    $env:VAULT_ALLOW_CAPTURE = '1'; & "$env:LOCALAPPDATA\Programs\Secret Vault\vault-gui.exe"

(use `C:\Program Files\Secret Vault\` for an all-users install). Close
the app afterwards and start it again from the Start menu to protect it
again. The approval window follows the setting that vaultd was started
with.

On Linux and macOS the app can be captured like any other window for now.

## Send a secret

**Send…** on an item makes a one-time link for someone who does not use
Secret Vault. It needs [cloud sync](15-cloud-sync.md): the encrypted text
waits on your own sync server, and the key is only in the link.

1. Open the item and press **Send…**.
2. Choose **What**: one field, the whole item as text, text you type, or a
   file up to 1 MiB. The whole item leaves out the one-time code's setup key.
3. Choose how many times the link works (1 to 10) and after how many hours it
   expires (1 to 168; 24 to start with).
4. Leave **Ask for a passphrase** ticked for anything secret (it starts ticked
   for passwords, card numbers and codes, PINs, hidden fields and secure
   notes). Type your own, or leave the box empty to get four words.
5. Add a note for yourself, such as who it is for, and press **Create link**.
6. Copy the link and send it. Give the passphrase another way, for example by
   phone. Both are shown only now.

The **Sent** page on the left lists your live links with your note, the views
left and when they expire. **Delete now** stops a link at once. If the list
says someone has tried wrong passphrases, delete it and make a new one. SSH
and OpenPGP keys and passkeys have no **Send…** button.

## Generator

![The Generator page with three random words picked](images/desktop-generator-styles.png)

**Generator**, under Tools in the sidebar, makes a password in one of three
styles ([which to choose](03-items.md#password-generator)):

1. Open **Generator**. The password appears at the top of the page.
2. Pick a style. Choosing one makes a new password in it straight away.
   - **Random characters**: 8 to 64 characters, with or without
     **Symbols**, optionally avoiding look-alike characters such as 0 and O.
   - **Three random words**: the UK NCSC's advice, such as
     `CupFishBiscuit`. Choose 3 to 10 words, what goes **Between words**
     (nothing, a hyphen, a dot or a space), whether each word starts with a
     capital, and whether to add a digit and a symbol at the end for sites
     that demand them.
   - **Apple style**: three groups of six letters, such as
     `fokjyb-Xewpud-hamu4s`. It has no settings.
3. Under the settings, the page says roughly how strong the style is, in
   bits. Each extra bit doubles the guesses needed.
4. Press **New** for another password, or **Copy password** to copy it.

New items use the style and settings you picked here when you press
**Generate** in the item form.

The page is the same on Linux, Windows and macOS.

## Import

1. Export from your old password manager
   ([how](03-items.md#import-from-another-password-manager)).
2. Open **Import** under Tools in the sidebar and choose the format:
   Bitwarden (unencrypted `.json`), browser passwords (`.csv`, which also
   covers Apple Passwords and Safari) or Zoho Vault (`.csv`).
3. Click **Browse…** next to **File**. Your system's own file window opens
   in your home folder; go to the export (usually in **Downloads**), select
   it and press **Open**. The window shows only files of the chosen kind
   (`.json` or `.csv`), so choose the format first.
   - You can also type or paste the file's full path into **File**, such as
     `~/Downloads/passwords.csv`. A path pasted with quotes around it
     (Windows **Copy as path**) works too.
4. Press **Import**. The app says how many items it brought in.
5. Delete the export file afterwards: it holds your passwords in plain text.

![The Import page with its Browse button](images/desktop-import.png)

| | Linux | Windows | macOS |
|---|---|---|---|
| The file window | Your desktop's own, through xdg-desktop-portal (GNOME, KDE and most desktops have it); zenity if there is no portal | The usual Windows Open window | The usual Finder Open window |
| If no window opens | The app says so; type the path, or install `xdg-desktop-portal` or `zenity` ([troubleshooting](08-troubleshooting.md#browse-opens-no-file-window-on-linux)) | Does not happen | Does not happen |

While the file window is open the vault window waits for it and does not
redraw; it carries on once you pick a file or cancel.

## Unlock methods

![The Unlock methods page](images/desktop-6-unlock-methods.png)

**Unlock methods**, under Tools in the sidebar, lists every way the vault
can be opened, one row each, with what it needs and the name you gave it.
Any one of them unlocks the vault on its own.

Under the list, a line counts them. With two or more it is green: losing
one won't lock you out. With only one it turns orange as a reminder to add
a recovery code or a second method, because if that one is lost, nothing
can open the vault.

**Remove** deletes a method after you press **Yes, remove** (this does not
rotate the vault key; for a lost or stolen factor use `vault revoke`, see
[chapter 2](02-unlocking.md#revoke-a-lost-or-stolen-factor)).

Under **Add a method**, pick Password, Security key, TPM or Recovery code.
A line under the choices says what each one is for. Give it a **Name**,
and fill in what it asks:

- **Password:** the new password, twice.
- **Security key:** your master password; tick **Also ask for the key's PIN
  every time** if you want the PIN required. Plug the key in, press **Add**
  and touch the key twice: once to register it and once to test it.
  - *Linux:* if the key has a PIN, type it in the **PIN** box. Many keys
    with a PIN want it even to register a touch-only method.
  - *Windows:* there is no PIN box. Windows opens its own security key
    window for each touch and asks for the PIN there. If your key has a PIN,
    tick **Also ask for the key's PIN every time**: Windows always checks
    the PIN of such a key, which gives a different secret, so a touch-only
    method fails with it.
- **TPM** (Linux and Windows): your master password, an optional **PIN**,
  and optionally **Stop working if Secure Boot settings change (PCR 7)**.
- **Recovery code:** the new code is shown once; write it down, or press
  **Copy recovery code**.

Each new method is test-unlocked before the app reports success.

On Windows the page also has a **Quick unlock with Windows Hello** box. Pick how
long Windows Hello may unlock after each full unlock (Off, or 1 to 24
hours) and press **Apply**; turning it on asks for Windows Hello once.

## Sync

**Sync**, under Tools in the sidebar, keeps the vault in step with your
other devices in one of two ways:

- **Cloud sync**, the card at the top: through a sync server in your own
  Cloudflare account ([chapter 15](15-cloud-sync.md)) or on a computer of
  your own ([chapter 16](16-cloud-sync-docker.md)). The card sets it up or
  joins with a link, shows **Add a device** (a one-time link and QR code),
  **Devices** with **Remove**, whether the sync helper is running, and
  **Turn off on this computer** or **Turn off everywhere…**.
- **Folder sync**, through a folder that OneDrive, Google Drive, Dropbox or
  Syncthing keeps up to date ([chapter 10](10-sync.md)). While cloud sync
  is on, the folder sync card is not shown; otherwise it is under **Or:
  folder sync**.

Each shows whether sync is on (green dot) and when the vault last synced.

| | Linux | Windows | macOS |
|---|---|---|---|
| Key details, **Copy public key**, **Ask before each use** | Yes | Yes | Yes |
| Security key and TPM rows under **Unlock methods** | Yes | Yes (Windows shows its own window for the security key's touch and PIN) | Security key only (no TPM) |
| **PIN** box for a security key | Yes | Not shown: Windows asks in its own window | Yes |
| **Quick unlock with Windows Hello** box | Not shown | Yes | Yes, as **Quick unlock with Touch ID** |
| **Sync** page | Yes | Yes | Yes |
| **Sharing** page, **Move to…** | Yes | Yes | Yes |

## Sharing

**Sharing**, under Tools, is for shared collections: a few items you share
with family while the rest stays private ([chapter 17](17-family-sharing.md)).
It shows your sharing card and safety code (**Copy my card**), a box to
**Join** with an invite link, and each collection with its people. The owner
of a collection also gets **Add a person** (paste their card, then an invite
link with a QR code), **New invite link**, **Remove** next to each person,
and **Delete for everyone…**; others get **Leave…**. **Make a shared
collection** is at the bottom, once cloud sync is on.

To put an item in a collection, open it and use **Move to…** under it.
Items in a collection have a **Shared** tag in the list.

## Encrypt and sign

Click **Encrypt and sign** under Tools to use your OpenPGP keys on files
and messages. The secret keys never leave vaultd. If a key has **Ask before
each use** on, vaultd opens a window for you to approve each use.

Pick a task at the top: **Encrypt**, **Decrypt**, **Sign** or **Verify**.
Each one works on **Text** (type or paste it) or a **File** (click
**Browse…** to pick it, or type its path, for example
`~/Documents/report.pdf`). Files can be up to about 15 MiB.
Switching tasks clears the form.

The result appears below the form. **Copy** puts it on the clipboard, and
**Save to file** writes it to the path shown; **Browse…** next to it picks
another folder or name. The app suggests a name, such as `report.pdf.asc`,
and never replaces an existing file.

### Encrypt

Use this to send someone a message only they can read, or to keep a file
only you can open.

1. Type or paste the message, or choose **File** and give its path.
2. Under **Who can read it**, tick your own keys. Tick yourself too if you
   want to be able to open it later.
3. For other people, paste their public key into **Other people's public
   keys**. It starts with `-----BEGIN PGP PUBLIC KEY BLOCK-----`. Or type
   the path of their key file, one per line. You can add several people.
4. To prove the message is from you, pick a key in **Also sign with**.
5. Leave **Binary output** off for mail or anything you paste. Turn it on
   for smaller files.
6. Press **Encrypt**, then copy or save the result.

![An encrypted message](images/desktop-pgp-encrypt.png)

### Decrypt

1. Paste the message (it starts with `-----BEGIN PGP MESSAGE-----`), or
   choose **File** and give its path (often ending `.asc` or `.gpg`).
2. Press **Decrypt**. vaultd tries each of your OpenPGP keys and says which
   one opened it.
3. The text stays hidden until you press **Show**. **Copy text** clears the
   clipboard after 30 seconds. **Save to file** suggests the name without
   `.asc`/`.gpg`, and the saved file is readable only by you (on Windows,
   keep it in your user folder).

![A decrypted file, hidden until shown](images/desktop-pgp-decrypt.png)

If no key fits, the message wasn't encrypted to any key in this vault.

### Sign

A signature lets others check that a text or file came from you and wasn't
changed. The app makes a **detached** signature: a separate small file you
send along with the original, which stays as it is.

1. Type the text, or choose **File** and give its path.
2. Pick your key in **Sign with**.
3. Press **Sign**. Save the result next to the file (for example
   `release-notes.txt.asc`) or copy it into your message.

![A detached signature for a file](images/desktop-pgp-sign.png)

Pasted text gets a "text" signature, so it still checks after a mail
program changes its line endings.

### Verify

1. In **What was signed**, give the text or file.
2. In **Signature**, paste the signature or give the path of its `.asc` or
   `.sig` file.
3. If someone else signed it, paste their public key (or its file path)
   into **Signer's public key**. Leave it empty for your own signatures.
4. Press **Verify**. "Good signature" in green names the key that signed
   it. If the text was changed, or the signature is from a key you didn't
   give, you see an error instead.

![A good signature](images/desktop-pgp-verify.png)

| | Linux | Windows | macOS |
|---|---|---|---|
| Encrypt and sign page | Yes | Yes | Yes |
| Decrypted files saved | Readable only by you | Folder's permissions: keep in your user folder | — |

## App passwords

On Linux, **App passwords** under Tools is about the passwords apps keep
in the vault through the Secret Service
([chapter 12](12-secret-service.md)):

- **Programs allowed** lists each program you allowed in the approval
  window, and when. **Take back** next to one (or **Take back all**) makes
  it ask again the next time.
- **Import from GNOME Keyring or KWallet** copies every password they hold
  into the vault. Do it before vaultd takes over the Secret Service; the
  keyring may ask for its own password first.

| | Linux | Windows | macOS |
|---|---|---|---|
| App passwords page | Yes | Not shown | Not shown |

## Activity

**Activity** (sidebar, under Tools) shows what each of your devices did
with the vault, newest first: unlocks and failed attempts, items opened,
fills, exports and changes of unlock methods, with the device, the item's
title and the program that asked. Filter by device, kind of event, item or
program, or show failed attempts only. At the top, each device's log has a
status; anything but *intact* is shown in red (what each means is in
[Troubleshooting](08-troubleshooting.md#the-signed-activity-log-of-every-device)).

Your own device's log shows *intact* in green; another device's shows
*chain intact* in amber, because its key is trusted the first time it is
seen (compare its safety code in the device list); anything else is red.

Under **Privacy** choose *full detail* or *unlocks only*, and how long
entries are kept (30, 90 or 365 days), then **Save**. Logging less or
keeping less asks for your master password. The choice is synced to your
other devices; where it logs less, each of them shows it as waiting until
you press **Use these** and confirm with your master password there. The page shows at most the newest 500 matching
entries; narrow the filters to see older ones.

## Good to know

![A login with a long name and web address, wrapped](images/desktop-long-title.png)

- **Long names and addresses wrap.** A long item name, username or web
  address wraps onto more lines. When the window is narrow, **Edit** and
  **Delete** move under the item's name, and the copy buttons move under
  their value, so nothing overlaps. In the item list a long name takes two
  lines; make the window wider or open the item to see all of it. On a
  small window the sidebar scrolls, and the top bar hides the lock timer
  (and then the Ctrl K hint) to keep the search box usable. In a window
  narrower than about 900 pixels the sidebar, the item list and the page
  margins get slimmer, so the open item keeps room to wrap. The window
  can't be made narrower than 760 pixels.

- The app checks the vault's state every 2 seconds without counting as
  activity, so the idle lock still happens while the window is open.
- Secrets you type or reveal pass through the window toolkit, which keeps
  short-lived copies it does not wipe. Lock the app when you step away.
