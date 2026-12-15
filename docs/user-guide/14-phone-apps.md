# 14. Phone and tablet apps

Secret Vault has apps for iPhone and iPad and for Android phones and
tablets, including foldables such as the Galaxy Z Fold and Flip and the
Pixel Fold. They keep the same encrypted vault as your computer, so you
can look up a password, copy a one-time code or fill a login in your
phone's browser.

Use them when:

- you want your logins and two-factor codes with you, not only at your desk;
- you want the phone's own AutoFill to fill passwords from Secret Vault in
  Safari, Chrome or another browser;
- you want a phone-only vault, without a computer at all.

> The phone apps are new and have not been tried on every device yet.
> Keep using test data, as for the rest of Secret Vault.

## Before you start

- **iPhone and iPad:** iOS or iPadOS 26 or later. The app isn't in the App
  Store yet. Testers invited by the project install it from Apple's
  **TestFlight** app ([below](#install-the-iphone-and-ipad-app)); anyone
  can also build it from source with Xcode on a Mac (see
  [mobile.md](../mobile.md#ios)).
- **Android:** Android 9 or later. The app isn't on Google Play; install
  it from the project's Releases page as described in
  [Install the Android app](#android) below.
- **To use your computer's vault**, turn on sync on the computer first
  ([chapter 10](10-sync.md)) with a folder in iCloud Drive, OneDrive,
  Google Drive or Dropbox, and install that service's app on the phone.
  The phone uses the same synced file.

## Install the Android app

The Android app is published on the project's
[Releases page](https://github.com/nishantnkumar-cell/PasswordVault/releases)
as an APK file (an Android app package), from version `0.2.0-beta.6` on.
Installing an app from outside Google Play is called *sideloading*. It is
free and needs no Google account.

### Android

1. On the phone, open the
   [Releases page](https://github.com/nishantnkumar-cell/PasswordVault/releases)
   in Chrome (or any browser). The newest version is at the top.
2. Under **Assets**, tap `secret-vault-<version>-android.apk`, for example
   `secret-vault-0.2.0-beta.6-android.apk`. If Chrome says the file may be
   harmful, tap **Download anyway**.
3. When the download finishes, tap **Open** (or open it later from the
   *Files* app, under *Downloads*).
4. The first time, Android says that for your security the phone isn't
   allowed to install unknown apps from this source. Tap **Settings**, turn
   on **Allow from this source**, then go back. You only do this once for
   each browser or file manager; you can turn it off again afterwards in
   *Settings > Apps > Special app access > Install unknown apps*.
5. Tap **Install**. Google Play Protect may say it hasn't seen this app
   before or that the developer is unrecognised; tap **More details** and
   then **Install anyway**. (It may offer to send the app for a scan; that
   is up to you.)
6. Tap **Open**, or find **Secret Vault** in your apps, and carry on with
   [Set up the app](#set-up-the-app).

Menu names differ a little between phone makers (Samsung calls the switch
*Allow permission*), but the steps are the same.

**Checking the app (optional).** Every Secret Vault APK is signed with the
same project key. The release's description ends with the key's SHA-256
fingerprint, and the APK is listed in `SHA256SUMS.txt` like every other
download (see [Checking a download](11-versions-and-upgrades.md#checking-a-download-optional)).
On a computer with Java or Android Studio installed you can compare the
key yourself: `keytool -printcert -jarfile secret-vault-<version>-android.apk`
prints a *SHA256* line that must match the fingerprint in the release
description.

**Updating.** Download and install the newer APK the same way, over the top
of the old one. Your vault, quick unlock and settings stay. The app doesn't
check for updates itself; watch the Releases page (on GitHub, **Watch >
Custom > Releases** sends you an email for each new version).

**If Android says "App not installed" or that the package conflicts with
an existing one,** you have a copy from somewhere else: one built by hand,
or downloaded from a GitHub Actions run before the app was on the Releases
page. Those are signed with a different key, so Android won't update them.
Make sure everything on that phone is synced to your computer
([Sync settings](#sync-settings)) or that you have a backup, because
uninstalling deletes the vault on the phone. Then uninstall the old Secret
Vault, install the APK from the Releases page, and set it up again with
**Use a vault from my computer**.

Google has announced that certified Android phones will only install apps
from verified developers, rolling out country by country from late 2026.
If your phone refuses to install the APK for that reason, please report
it on the project's Issues page.

## Install the iPhone and iPad app

The iPhone and iPad app is not in the App Store yet. Until it is, it comes
through **TestFlight**, Apple's app for trying apps before they are
released. The project owner invites testers by email.

1. On the iPhone or iPad, install **TestFlight** from the App Store (it's
   free, made by Apple).
2. Open the invitation email on the same device and tap **View in
   TestFlight** (or open the public link you were given).
3. In TestFlight, tap **Accept**, then **Install**.
4. Open **Secret Vault** from the home screen and carry on with
   [Set up the app](#set-up-the-app).

TestFlight installs updates when the project uploads a new version; you can
turn on automatic updates on the app's page in TestFlight. Each test build
works for 90 days, after which TestFlight asks you to install a newer one.
Your vault stays on the device across updates.

**Building it yourself instead.** With a Mac and Xcode you can build the
app from source ([mobile.md](../mobile.md#ios)). A build signed with a free
Apple Account runs for 7 days and **can't fill passwords in other apps**:
Apple only allows AutoFill providers from paid developer accounts. The
TestFlight app has AutoFill.

## Set up the app

The first screen offers three choices.
Button names below are the iPhone's; Android uses the same words in
sentence case (for example *Use a vault from my computer*).

### Join cloud sync with a link

If your computer uses cloud sync ([chapter 15](15-cloud-sync.md) or
[16](16-cloud-sync-docker.md)):

1. On the computer, click **Add a device** on the **Sync** page. It shows a
   QR code.
2. On the phone, tap **Join with a Link from My Computer**, tap the QR code
   button and point the camera at it (or paste the link), and tap **Join**.
3. Type your master password and tap **Unlock**.

From then on changes go both ways through your sync server: as you make
them, when you open the app, and with **Sync now** in **Settings**. A change
made on another device arrives the next time the app syncs; there is no live
update while the app stays open.

On Android, cloud sync works in every APK on the Releases page (from `0.2.0-beta.6`). For a
server on your home network, the phone must be on that network (or your VPN).

### Use the vault from your computer

With folder sync on your computer ([chapter 10](10-sync.md)):

1. Tap **Use a Synced File from My Computer** (Android: *Use a vault from
   my computer*).
2. The file picker opens. Go to the synced folder (for example *iCloud
   Drive*, *OneDrive* or *Drive*) and pick the vault file, for example
   `vault.svault`.
3. Type your master password and tap **Unlock**. This takes a few seconds:
   the phone does the same slow, deliberate key check as your computer.
4. The app offers Face ID, Touch ID or your fingerprint for next time.
   Turn it on if you like (see [Unlocking](#unlocking)).

From now on the app merges with that file whenever you open it, so an
item you add on the computer shows up on the phone and the other way round.

### Start a new vault on the phone

1. Tap **Create a New Vault**.
2. Choose a master password and type it twice. Use at least 12 characters,
   or four random words.
3. The next screen shows your **recovery code**. Write it on paper and keep
   it somewhere safe. It is the only way in if you forget the password, and
   it is shown only now. Tick **I wrote it down** to go on.
4. Choose whether to unlock with Face ID, Touch ID or your fingerprint.

To use this vault on a computer later, turn on sync in **Settings > Folder Sync**
(below), then join it from the computer as described in
[chapter 10](10-sync.md#join-from-another-device).

## Unlocking

The app is locked when it starts, and locks itself 5 minutes after you
leave it (change this in **Settings > Lock After**).

- **Face ID, Touch ID or fingerprint.** If you turned it on, the app asks
  as soon as it opens. Cancel to type the password instead.
- **Master password.** Type it and tap **Unlock**.
- **Recovery code.** Tap **Use recovery code instead**.

Your face or fingerprint stands in for the password for up to 14 days.
After that, and whenever you add a new face or fingerprint to the phone,
the app asks for the master password once more. If an unlock method was
removed on another device, the vault gets a new key and the phone asks
for the password again too.

Security keys, TPM and phone passkeys are unlock methods of a particular
computer. The phone app lists them under **Settings > Unlock Methods** as
"Works on the computer that added it" and doesn't use them. On iPhone and
iPad you can still remove them there
([Change unlock methods](#change-unlock-methods-on-the-phone)).

## Change unlock methods on the phone

*iPhone, iPad and Android.* On Android the same things are under **Settings > Unlock methods**: tap a method to remove it, or use **Change master password**, **Make a new recovery code** and **Remove all other unlock methods**. The steps below use the iPhone names.

Open **Settings > Unlock Methods**. The top of the screen lists every way
the vault can be unlocked: your master password, your recovery code, and
any security key, TPM or phone passkey added on a computer. A green tick
means it works on this phone.

### Change the master password

Use this when you want a new password, for example because you typed the
old one where someone could see it.

1. Tap **Change Master Password**.
2. Type your current master password.
3. Type the new one twice. Use at least 12 characters, or four random words
   (the **Generator** tab makes them).
4. Tap **Change**. It takes a few seconds.

Your recovery code, security keys and the other unlock methods keep
working. Your computer and other phones use the new password from their
next sync. Face ID and Touch ID keep working on this phone.

### Make a new recovery code

Use this if you lost the paper with your recovery code, or think someone
saw it.

1. Tap **Make a New Recovery Code**, then **Make New Code**.
2. Write the new code on paper. It is shown only now.
3. Switch on **I wrote it down** and tap **Done**.

The old recovery code stops working on every device once they sync.

### Remove one unlock method

Use this for a security key you no longer have, or a computer you sold
after resetting it.

1. Swipe left on the method (or touch and hold it) and tap **Remove**.
2. Confirm.

You can't remove the vault's only master password here, because that is
how the phone unlocks. Change it instead.

Removing a method doesn't change the vault's key. If the key or device
might be in someone else's hands, use the next section instead.

### Lost a device or key? Remove all other unlock methods

Use this if a phone, a computer or a security key was lost or stolen.

1. Tap **Remove All Other Unlock Methods**.
2. Read the two lists: what stops working (every security key, TPM, phone
   passkey, other password and your recovery code) and what keeps working
   (your master password, Face ID or Touch ID on this phone, and all your
   items).
3. Type your master password and tap **Remove**.
4. Write down the new recovery code it shows, switch on **I wrote it
   down** and tap **Done**.

The vault gets a new key, so saves from now on can't be opened with what
was removed. Your other phones and computers ask for the master password
once, at their next sync. Afterwards, add security keys or the TPM again in
the desktop app ([chapter 2](02-unlocking.md)). A copy of the vault saved
before this (a backup, for example) still opens with the old methods.

## Import from another app

*iPhone, iPad and Android.* On Android, open **Settings > Import from another app**, tap **Choose export file** and pick the file; **Delete the export file** removes it afterwards where the file's app allows it.

You can bring your passwords over from another password manager:

1. Export them from the other app as a file:
   - **Apple Passwords:** on a Mac, open the Passwords app and choose
     **File > Export All Passwords to File**. Save it in iCloud Drive. It
     includes one-time codes.
   - **Bitwarden:** **Tools > Export Vault**, format **.json**. Choose the
     unencrypted export.
   - **Chrome or Edge:** **Settings > Passwords > Export passwords**.
   - **Firefox:** **Passwords**, the **⋯** menu, **Export Passwords**.
2. In Secret Vault, open **Settings > Import from Another App** and tap
   **Choose Export File**.
3. Pick the file in Files. The app says how many items it added.
4. Tap **Delete the Export File**. It holds every password in plain text.
   Then empty **Recently Deleted** in the Files app.

Every entry becomes a new item, so importing the same file twice adds
everything twice. What is brought over is the same as on the desktop
([chapter 3](03-items.md#import-from-another-password-manager)).

## SSH and PGP keys on the phone

*iPhone and iPad.*

SSH and OpenPGP keys you keep in the vault are listed under the **SSH and
PGP Keys** filter. Open one to see:

- its type and **fingerprint**, to check it is the key a website or server
  shows;
- the **public key** (for SSH) or **public certificate** (for OpenPGP), with
  **Copy** and **Share**.

To add your SSH key to GitHub from the phone: open the key, tap **Copy
Public Key**, then in GitHub go to **Settings > SSH and GPG keys > New SSH
key** and paste it.

The phone never shows or exports the private key, and doesn't use keys
itself: your computer's vault daemon does the SSH logins, Git signing and
OpenPGP work ([chapter 6](06-ssh-and-git.md), [chapter 7](07-openpgp.md)).

### Make a new SSH key on the phone

1. On the item list, tap **+** and choose **SSH Key**.
2. Give it a name, such as **GitHub** or **Home Server**. The name goes at
   the end of the public key.
3. Keep **Ed25519**, unless an older server refuses it; then choose
   **ECDSA P-256**.
4. Leave **Ask Before Each Use** on if you want your computer to show an
   approval window before each use.
5. Tap **Make Key**, then open the new item to copy its public key.

Once the vault syncs, your computer's `ssh` and `git` can use the key. To
make an OpenPGP key, use the desktop app.

## Keyboard shortcuts on iPad

With a keyboard attached to an iPad (or an iPhone), these shortcuts work.
They are also in the iPadOS menu bar (move the pointer to the top of the
screen), and holding ⌘ lists them.

| Shortcut | What it does |
| --- | --- |
| ⌘N | New login (other kinds are under **File > New Item**) |
| ⌥⌘N | New window |
| ⌘F | Search |
| ⌘E | Edit the open item |
| ⇧⌘C | Copy the open item's password |
| ⌥⌘C | Copy its username |
| ⌃⌘C | Copy its one-time code |
| ⌘R | Sync now |
| ⌘L | Lock |

⌘F works in the side-by-side layout; on a narrow window, tap the search
tab.

## Find and use your items

**On a phone**, the tabs at the bottom are **Items**, **Codes**,
**Generator**, **Settings** and a search button. On iPhone the tab bar
shrinks while you scroll.

While the vault is unlocked, the app icon (the white keyhole) shows in
green: at the top left of the Items screen on iPhone and Android, and in the
status pill at the bottom of the sidebar on iPad. Tap it on the Items screen
to lock the vault. On the lock screen the icon is red.

**On a tablet, an unfolded foldable, or a wide split-screen window**, the
app shows the list and the item side by side. On iPad there are three
columns, as in the desktop app: categories, items, and the chosen item.
Folding or unfolding the phone switches between the two layouts without
losing your place.

To use an item:

1. Find it: scroll, tap a filter such as **Logins** or **Cards**, or search
   by name, username or website.
2. Tap it to open it.
3. Tap the copy button next to a field. Passwords, card numbers and codes
   are cleared from the clipboard after 60 seconds (change this in
   **Settings**). Tap the eye to show a hidden value.

To add an item, tap **+** (iPhone and iPad) or **New item** (Android) and pick
**Login**, **Secure note**, **Card** or **Identity**. A new login comes with
a strong generated password; tap the dice to make another.

To edit or delete an item, open it and tap **Edit**, or **Delete**. A
deleted item is deleted on every device that syncs this vault.

### One-time codes

The **Codes** tab shows the current code for every login that has one, with
a ring that empties as the code ages. Tap a code to copy it.

To add a code from the Codes tab:

1. On the website, turn on two-factor sign-in (it may be called 2-step
   verification or an authenticator app). The site shows a QR code.
2. In Secret Vault, open **Codes** and tap **+** (iPhone and iPad) or
   **Add code** (Android). With no codes yet, the button is in the middle
   of the screen.
3. Tap **Scan QR Code** (iPhone and iPad) or the QR button (Android) and
   point the camera at the site's QR code. If you can't scan it, tap "Can't
   scan?" (or similar) on the website and paste the setup key it shows
   instead.
4. The app shows the current code so you can check it. Type it into the
   website to finish turning on two-factor sign-in.
5. Under **Save To**, keep **A new login** and give it a name and account,
   or pick the login you already have for that site. A login only shows
   in the list if it has no code yet. When the QR code names the site, the
   name and account are filled in for you, and if exactly one of your
   logins matches, it is picked.
6. Tap **Save**.

Keeping the code on the same login as the password lets AutoFill offer the
code right after the password (iPhone and iPad).

You can also add or replace a code by editing a login: under **One-Time
Codes**, scan the QR code or paste the setup key.

**iPhone and iPad:** you can also set up a code straight from a website's
QR code or setup link. Open the Settings app, go to **General > AutoFill &
Passwords > Set Up Codes In** and choose **Secret Vault**. From then on,
when you point the Camera at a setup QR code (or tap a setup link) and
choose **Set up verification code**, Secret Vault opens a new login with
the code, the site's name and your account already filled in. Add the
password if you want it saved too, then tap **Save**. If the vault is
locked, it asks you to unlock first. Android has no system-wide setting
like this; scan the QR code from the login's edit screen instead.

On a half-folded Android foldable (tabletop position), the Codes tab shows
the chosen code large on the top half and the list on the bottom half.

### Password generator

The **Generator** tab makes a password in one of three styles. Pick one at
the top ([which to choose](03-items.md#password-generator)):

- **Random**: move the slider for length and switch kinds of characters on
  or off to suit a site's rules.
- **3 Words** (Android: **3 words**): three random words, the UK NCSC's
  advice, such as `CupFishBiscuit`. Change the number of words, what goes
  between them, capitals, and an optional digit and symbol at the end.
- **Apple Style** (Android: **Apple style**): such as
  `fokjyb-Xewpud-hamu4s`, easy to type on a phone keyboard.

The text under the choice says how strong the style is. Tap **New** for
another password and **Copy** to copy it. The dice button in the item
editor, and the password a new login starts with, use the style you picked
here. On Android the random style's own settings are not remembered for the
editor, which uses 20 characters of every kind.

## Fill passwords in other apps (AutoFill)

### Turn it on

- **iPhone and iPad:** in the app go to **Settings > Turn On AutoFill**,
  or open the Settings app, go to **General > AutoFill & Passwords** and
  switch on **Secret Vault**. This needs the TestFlight (or, later, App
  Store) app: a copy you built yourself with a free Apple Account is not
  listed there.
- **Android:** in the app go to **Settings > Use Secret Vault for
  autofill** and choose **Secret Vault**. (In Android's own settings this is under *Passwords,
  passkeys and accounts* or *Autofill service*, depending on the phone.)

### Fill a login

1. Open the website's sign-in page in your browser and tap the username
   field.
2. **iPhone:** a suggestion for the site may appear above the keyboard; tap
   it and confirm with Face ID or Touch ID. Or tap **Passwords** above the
   keyboard and pick **Secret Vault**.
   **Android:** tap the Secret Vault suggestion. If the vault is locked, tap
   **Unlock Secret Vault** first.
3. Pick the login. Secret Vault fills the username and password.

Secret Vault offers a login only on the websites saved in it (the **Websites**
section of the login), the same rule the browser extension uses, so a
look-alike site gets no suggestion. On Android, a page can show a sign-in
box from another site inside it (an embedded frame). Secret Vault checks the
site of the password field itself: it suggests logins for that site only, and
never puts a username into a field from a different site. In apps that aren't web pages, nothing
is suggested automatically: search for the login, and if it is saved for a
different site, the app asks you to confirm before filling.

On iPhone and iPad, AutoFill unlocks only with Face ID or Touch ID. If
those are off, or the 14-day password check is due, open Secret Vault and
unlock it there once.

If no suggestion appears, check that **Unlock with Face ID** (or Touch ID)
and **Suggest Logins Above the Keyboard** are on in the app's
**Settings**, and that the login's website is the site you are on. Then
open the app once: it tells iOS about your logins each time it opens
unlocked.

## Passkeys on the phone

A passkey lets you sign in to a website or app without a password: Secret
Vault keeps it in your vault, and it syncs to your other devices with the
vault. Passkeys made on a computer (with the browser plugin) work on the
phone, and the other way round.

**You need:** iOS or iPadOS 17 or later, or Android 14 or later, and
AutoFill turned on for Secret Vault ([Turn it on](#turn-it-on)). On Android
the same setting covers passkeys: in Android's *Passwords, passkeys and
accounts*, Secret Vault must be chosen (or switched on as an additional
provider). On iPhone, Secret Vault must be on in **General > AutoFill &
Passwords**.

### Save a new passkey

1. On the website or app, choose to create a passkey (often under security
   or sign-in settings).
2. The system shows where to save it. Choose **Secret Vault** (iPhone: it
   may say *Save in Secret Vault*; Android: *Secret Vault*).
3. Unlock with Face ID, Touch ID or your fingerprint (Android also accepts
   your master password).
4. Check the website and account, then tap **Save Passkey**. It is saved in
   the vault before the website is told, so it is never lost halfway.

### Sign in with a passkey

1. On the website or app, choose to sign in with a passkey (some sites offer
   it straight away when you tap the username field).
2. Pick the passkey from **Secret Vault** in the system's list. If the vault
   is locked, Android shows **Unlock Secret Vault** first; iPhone asks for
   Face ID or Touch ID.
3. Tap the account. You are signed in.

### See and delete passkeys

Passkeys are listed with your other items, with a key-and-person icon; filter
by **Passkeys** to see only them. A passkey shows its account and website.
It can't be edited, because the website made it. **Delete** removes it
(after 30 days in the trash on computers); remove it in the website's
security settings too, or the website keeps offering it.

Good to know:

- Each passkey works only on the website it was made for. A look-alike site
  gets nothing.
- On iPhone, Secret Vault unlocks inside the passkey sheet only with Face ID
  or Touch ID (as for passwords). If those are off, open the app and unlock
  it once.
- Apps (not websites) that use passkeys are recognised by their signing
  certificate; the website decides which apps it accepts.

## Sync settings

**Settings > Cloud Sync** (iPhone and iPad) shows your sync server, when
the vault last synced and any problem. **Sync Now** syncs straight away;
**Stop Cloud Sync on This Device** removes this phone's access to the
server and keeps the vault on the phone. When cloud sync is off, **Join with
a Link from My Computer** turns it on with a link from your computer, and
the folder sync settings below are shown instead.

**Settings > Folder Sync** (Android: *Folder sync*) shows when the vault last
synced.

- **Sync Now** merges straight away. Pulling down on the item list does the
  same.
- **Use My Computer's Synced File** (Android: *Sync with my computer*),
  shown when sync is off, picks a synced vault file in the file picker.
- **Save a Synced Copy to iCloud Drive** (Android: *Start a new synced
  copy*), shown when sync is off, puts this phone's vault in a folder you
  choose, for your other devices to join.
- If an item was changed on two devices at once, both versions are kept and
  one gets "(conflict)" after its title. Keep the right one and delete the
  other.
- If an unlock method was removed on another device, the app asks for your
  master password to take the new key.

## Shared collections

*iPhone, iPad and Android.* A shared collection is a small vault you share
with family ([chapter 17](17-family-sharing.md) on a computer). On the phone:

1. **Settings > Shared collections > Your sharing card** (iPhone: **Settings >
   Shared Collections**). Type your name once, then send the card to the person
   who made the collection and read them the safety code.
2. They add you and send an invite link (it works once, for 10 minutes).
3. **Join a Shared Collection**, paste the link.

The collection's items then show beside yours (Android: chips above the list;
iPhone: **Settings > Shared Collections**). You can add, edit and delete items in
it, and move one of your own items in or out. Leave removes this phone's
access. You can't make a collection, add or remove people or delete a
collection on the phone.

**Updates arrive by themselves.** While the app is open and unlocked it asks
your sync server every 30 seconds whether anything changed and merges it. Change
the interval, or turn it off, in the same place.

## Differences between phones, tablets and computers

| | iPhone and iPad | Android | Computers (Linux, Windows, macOS) |
| --- | --- | --- | --- |
| Unlock with face or fingerprint | Face ID, Touch ID | Fingerprint, face (strong biometrics only) | Windows Hello on Windows, Touch ID on a Mac |
| Unlock with security key, TPM, phone passkey | No | No | Yes |
| AutoFill in browsers | Yes, Face ID or Touch ID to unlock inside AutoFill | Yes, full unlock inside AutoFill | Browser extension |
| One-time codes in AutoFill | Yes | Yes | No |
| Passkeys | Yes, iOS and iPadOS 17 or later | Yes, Android 14 or later | Browser plugin (Chrome, Edge, Firefox); system-wide later |
| Set up a code from the camera or a link | Yes ("Set Up Codes In") | No, scan in the app | No camera: paste the key or read a QR screenshot (**Add code**, `vault code add`) |
| Save a new login when you sign up in another app | Not yet | Yes: after you submit a form, or share a page to Secret Vault | Browser extension |
| Sync | Cloud sync with a link, or iCloud Drive, OneDrive, Dropbox through Files | Google Drive, OneDrive, Dropbox through the file picker (cloud sync not yet) | Cloud sync, or any synced folder |
| Change master password, new recovery code, remove unlock methods | Yes | Not yet (use a computer) | Yes |
| Import from another password manager | Yes, from Files | Not yet (use a computer) | Yes |

| Save a new login when you sign up in another app | Not yet | Not yet | Browser extension |
| Sync | Cloud sync with a link, or iCloud Drive, OneDrive, Dropbox through Files | Cloud sync with a link, or Google Drive, OneDrive, Dropbox through the file picker | Cloud sync, or any synced folder |
| Change master password, new recovery code, remove unlock methods | Yes | Yes | Yes |
| Import from another password manager | Yes, from Files | Yes, from a file picker | Yes |
| SSH and OpenPGP keys | Public key shown, copied and shared; SSH keys made; not used | Shown, not used | Yes |
| Keyboard shortcuts | iPad and iPhone with a keyboard | No | Yes |
| Screenshots of the app | Allowed; hidden in the app switcher | Blocked | Allowed |
| Side-by-side layout | iPad, wide windows | Tablets, unfolded foldables, wide windows | Always |

## Things to know

- **Remove the vault from a phone** in **Settings > Remove Vault from This
  Device** (Android: *Remove the vault from this device*). Items that were never synced are lost. Your computer and the
  synced copy are not changed.
- **A lost or stolen phone** can't open the vault without your face,
  fingerprint or master password. The phone limits face and fingerprint
  attempts and then asks for its passcode.
- **Phone backups.** Android backups leave the vault out. iPhone backups
  include the encrypted vault file but not the Face ID or Touch ID key, so a
  phone restored from a backup asks for the master password. Sync, or the
  backups in [chapter 8](08-troubleshooting.md#back-up-your-vault), are the
  reliable way to keep a copy.
