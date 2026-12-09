# 4. Browser autofill

The browser extension fills your username and password into a login form
when you ask it to. It is built so that a malicious or hacked website cannot
trick it into handing over a login:

- It never fills anything on its own when a page loads. You always click or
  press the shortcut.
- It offers and fills a login only on the website saved in that item (see
  [Websites and matching](03-items.md#websites-and-matching)).
- It fills only visible, enabled fields: hidden or invisible decoy fields
  are skipped.
- The extension's pairing is limited to autofill. Even if the browser were
  compromised, it cannot list your whole vault, export it or change it.

## Which browsers

| Browser | Linux | Windows | macOS |
|---|---|---|---|
| Google Chrome | Yes | Yes | Yes |
| Chromium | Yes | Not registered by the installer | Yes |
| Microsoft Edge | Yes | Yes | Yes |
| Firefox 128 or newer | Yes | Yes | Yes |

Other Chromium-based browsers (Brave, Vivaldi) are not set up by the
installer. Safari is not supported. On macOS, `vault-native-host` is inside
the app: `~/Applications/Secret Vault.app/Contents/MacOS/vault-native-host`
([chapter 13](13-macos.md#browser-autofill)).

## Set it up

You need `vaultd` running, a vault created, and `vault-native-host`
built ([chapter 1](01-getting-started.md)). The *native host* is the small
program the browser starts to talk to `vaultd`.

### 1. Load the extension

The extension is not in the browser stores yet, so you load it from the
source folder.

**Chrome, Chromium or Edge**

1. Open `chrome://extensions` (Edge: `edge://extensions`).
2. Turn on **Developer mode**.
3. Click **Load unpacked** and choose the `extension` folder inside
   `PasswordVault`.
4. Copy the **ID** shown on the extension's card (32 letters).

**Firefox**

1. Open `about:debugging#/runtime/this-firefox`.
2. Click **Load Temporary Add-on** and choose `extension/manifest.json`.
3. Its ID is always `autofill@passwordvault.dev`.

Firefox removes temporary add-ons when it closes, so you load it again after
each restart until the extension is signed.

### 2. Register the native host

Tell the browser where `vault-native-host` is and which extension may start
it. Use the Chrome/Edge ID from step 1, and add the Firefox ID if you use
Firefox:

Linux:

```sh
vault-native-host --install CHROME_EXTENSION_ID autofill@passwordvault.dev
```

Windows (PowerShell, in the `PasswordVault` folder):

```powershell
target\release\vault-native-host.exe --install CHROME_EXTENSION_ID autofill@passwordvault.dev
```

On Linux this writes `dev.passwordvault.host.json` into the Chrome,
Chromium, Edge and Firefox configuration folders. On Windows it writes the
files to `%APPDATA%\vault\` and registers them for Chrome, Edge and Firefox
in your user's registry. Leave out the second ID if you do not use Firefox.

If you rebuild or move `vault-native-host`, or the Chrome extension ID
changes (it can when you load it from another folder), run `--install`
again.

### 3. Connect the extension to the vault

1. Click the Secret Vault icon in the toolbar (pin it from the puzzle-piece
   menu if you do not see it).
2. Click **Connect this browser**.
3. `vaultd` opens a window asking whether to allow **"browser"** with
   **autofill** access, and names the program asking. Click **Allow**.

No desktop available? Run `vault-native-host --pair --password` in a
terminal and type your master password instead.

## The popup at a glance

Click the Secret Vault icon in the toolbar. What you see depends on the
vault:

- **Locked:** a red lock, *Secret Vault is locked*, and the site you are on.
  Type your master password and click **Unlock**. When quick unlock is on and
  still open, a button above it unlocks without typing: **Unlock with Touch
  ID** on a Mac, **Unlock with Windows Hello** on Windows, and **Unlock with
  your login password or fingerprint** on Linux (polkit). See
  [Quick unlock](02-unlocking.md#quick-unlock-with-windows-hello-windows).
- **Open:** a green lock at the top left, the site's name and *Unlocked*
  (with *secure connection* on `https` pages). Click the green lock to lock
  the vault. The button at the top right opens the Secret Vault app.

Three tabs run along the bottom:

| Tab | What it is for |
| --- | --- |
| **This site** | The logins, passkeys, cards and addresses for the page you are on. |
| **Generator** | Make a new password for a sign-up or change-password form. |
| **Settings** | Turn on suggestions in pages, offers to save logins and passkeys, or turn off phishing warnings. |

## Fill a login

1. Go to the site's login page.
2. Click the Secret Vault icon, and unlock if it asks.
3. On **This site**, each saved login is a card with the login's name and
   username. Click **Fill** on the one you want.

Each login card also has:

- **Copy username** and **Copy password**, for forms the plugin can't fill.
  The clipboard is cleared after 30 seconds while the popup stays open. If you
  close the popup first, nothing clears it, so paste and copy something else.
- For a login with a one-time code (TOTP): the current code, a ring showing
  the seconds left, and **Copy code**. A new code appears when the old one
  runs out.

Passkeys saved for the site are listed too, as *Passkey* with the account.
They are used through the site's own sign-in button (see
[Passkeys](#passkeys)).

**Shortcut:** press **Ctrl+Shift+L** on a login page. It fills straight
away when exactly one login matches the site; otherwise open the popup and
choose. You can change the shortcut in `chrome://extensions/shortcuts` or
Firefox's add-on settings.

The username goes into the visible text field just before the first
visible password field, and the password into that field. Forms split over
two pages (username first, then password) need one fill per page.

### Search your whole vault

When the login you want is saved under another site (for example a shop that
signs you in on its partner's address):

1. On **This site**, type part of the login's name, username or address in
   **Search your whole vault**. The list shows names and usernames only.
2. Click **Fill** on the one you want.
3. If it is saved for another website, a Secret Vault window opens: it names
   the login, the page you are on and the program asking. Click **Allow** only
   if you use this login on that page too. Only the username and password are
   filled; one-time codes and notes stay in the vault.

Clear the search box to see this site's logins again.

### Login forms inside another site's frame

Some sites embed their login form from another domain, for example a bank
that uses a separate sign-in provider. If the page has no visible form of
its own but contains frames from other sites, the popup says so and shows a
**Fill in https://...** button for each one.

Click one only if you trust that site with this login. The browser then asks
you to grant the extension access to that site; the access is removed again
right after the fill. The vault still releases the login only for the site
of the tab you are on.

## Fill a card or an address

On an `https` checkout or address form, **This site** also lists your cards
and addresses (identities) under *Fill a card or address*; cards say
*asks first*. They appear only when the page has fields
for them: a card number field for cards, a name or address field for
addresses.

- **Address:** click **Fill** and the name, email, phone and address go
  into the matching fields.
- **Card:** click **Fill**. The popup says *Confirm in the Secret Vault
  window*, and a Secret Vault window opens naming the card (for example
  *Travel (Visa •••• 1111)*), the site and the program asking. Press
  **Allow** to fill it, or **Deny**. **Deny** has the focus, so pressing
  Enter does not allow by accident. Opening the window may close the popup;
  the fill still completes.

Why the extra step for cards: a login is only ever filled on its own
website, but a card is not tied to any site, so the vault asks you each
time instead. A program holding the browser's pairing therefore cannot
read your cards without you seeing it.

Things to know:

- Only the page's top frame is filled. Many checkouts put the card fields
  inside the payment provider's own frame (Stripe and similar); those are
  not filled yet, so copy the number from the desktop app instead.
- Notes and custom fields are never sent to the browser.
- On Linux and Windows alike, the approval window needs `vaultd` to run in
  your desktop session. A `vaultd` started with `--no-prompt` cannot fill
  cards; addresses still work.

## Suggestions under sign-in fields

Turn this on and your logins appear under a site's sign-in fields, so you
don't need to open the popup.

1. Open the popup, click **Settings** and turn on **Suggestions in pages**.
   The first switch you turn on asks your browser for access to all
   websites; allow it. Reload pages that were already open.
2. On a sign-in page, click into the username or password field. If the
   vault is open and has a login for this site, a small Secret Vault list
   appears under the field with each login's name and username.
3. Click one to fill it. Press Escape or click elsewhere to close the list.
4. Don't want it on a site? Click **Not on this site** at the bottom of the
   list. To get it back there, turn the setting off and on again.

Nothing appears while the vault is locked, on plain `http` pages (except
`localhost`) or for sites with no saved login. The list is the plugin's own
page in a frame: the website can't read it.

## Offers to save logins

Turn this on and the plugin offers to save a login after you sign up or sign
in, and to update a password you change.

1. Open the popup, click **Settings** and turn on **Offer to save logins**.
   Allow access to all websites if the browser asks. Reload open pages.
2. Sign up or sign in on a site as usual. When the next page loads, a
   *Save this login?* panel appears at the top right, with the name (from the
   site), username and password (hidden; click **Show** to see it).
3. Change the name or username if you like, then click **Save login**. The
   login is saved for that site's address.
   - **Not now** closes the panel.
   - **Never for this site** stops offers on that site. Turn the setting off
     and on again to undo it.
4. If you already have a login with that username for the site and the
   password is new, the panel says *Update the saved password?*. Click
   **Update password**, then **Allow** in the Secret Vault window that opens.
   The old password is kept in the login's history.

Nothing is offered when the login is already saved exactly as typed, while
the vault is locked, or on plain `http` pages (except `localhost`). Logins
are never saved without you clicking **Save login**. The offer waits two
minutes at most.

## Phishing warnings

A phishing site copies a real one and hopes you type your password into it.
Secret Vault checks every page against the sites you have saved logins for,
and warns you when something is off.

**Lookalike sites.** When a page's address looks like one of your saved
sites but is a different site, the plugin never fills that site's login
there, and warns: *This is not paypal.com*. It catches:

- letters from other alphabets that look the same, such as a Cyrillic `а` in
  `аpple.com` (often shown as `xn--pple-43d.com`);
- digits for letters and similar swaps: `paypa1.com`, `micros0ft.com`,
  `rnicrosoft.com` (`rn` for `m`);
- one or two letters off: `paypall.com`, `microsfot.com` (for names of five
  letters or more);
- your saved site's name in front of another site, or as a word of its name:
  `paypal.com.evil.example`, `accounts-google.com.example`,
  `paypal-secure.com`.

If you have logins saved for two sites that look alike, both warn: *This site
looks like paypal.com*. One of them may be a fake, so check the address.

**Where you see it.** The Secret Vault button in the toolbar turns red with
**!**, a notification names the real site (if you allowed notifications), and the popup shows the warning at
the top of **This site**. Nothing appears inside the web page itself, so the
site cannot see or hide the warning, or learn anything about your vault
from it.

**Pages with no name or no https.** A page whose address is a bare IP
address (`https://192.0.2.7`), or that is plain `http` (except `localhost`),
gets a warning too, and no login is filled there unless you saved one for
exactly that address. An address that mixes alphabets is flagged even when
it looks like none of your sites.

**A password from another site.** When you type or paste a password by hand
and it is the one saved for another site, you get the same red **!** and a
notification: *This is your password for paypal.com. Is this really
paypal.com?* If it isn't, don't sign in, and change that password on the
real site. You get no warning when the same password is also saved for the
site you are on, unless that site looks like the other one.

**Saving a login on a lookalike.** If you have **Offer to save logins** on
and save a login on a page that looks like one of your saved sites, a Secret
Vault window asks first, naming the page and the site it looks like. Allow
only if you are sure the page is real.

Both warnings are on to start with. To turn them off, open **Settings** and
turn off **Phishing warnings**. They work once you have given the access to
websites that **Suggestions in pages**, **Offer to save logins** or
**Passkeys** asks for; without it, only the popup checks the page you open
it on. Notifications are optional: the browser asks when you turn the
warnings on, or press **Also notify me** under a warning in the popup.
Without them you still get the red **!** and the popup banner.

Things to know:

- Only your own typing is checked, a moment after you stop, at most a few
  times per page and site. Passwords the plugin fills are not checked. A
  page can still change the field as you type; it learns nothing either
  way, because nothing it can see depends on the answer.
- A warning can be wrong. A company that uses several names (for example
  `paypal-community.com` next to `paypal.com`) can look like a lookalike,
  and two unrelated sites can be a letter apart. If you are sure, sign in
  as usual, copying the password from the Secret Vault app if you need it.
- The same name under another ending (`amazon.de` and `amazon.com`) is not
  flagged: it is usually the same company. Sites under shared addresses such
  as `github.io` are each their own site.

## Make a new password

1. On a sign-up or change-password page, open the popup and click
   **Generator** at the bottom.
2. Pick a style. A new password appears straight away, with how strong it
   is:
   - **Random:** letters, digits and symbols. Drag the slider for 12 to 64
     characters (24 to start with). Best when you never type it.
   - **Words:** random words written together, such as `CupFishBiscuit`
     (the UK NCSC's advice). Drag the slider for 3 to 10 words. Easy to
     remember and type.
   - **Apple style:** such as `fokjyb-Xewpud-hamu4s`. Easy to type on a
     phone. [Which to choose](03-items.md#password-generator)
3. Click **Fill the new password on this page**. It goes into the page's new
   password fields (both the password and its confirmation on most sign-up
   forms). Or click **Copy** and paste it yourself. **Another** makes a new
   one.
4. Once the site has accepted it, save the login in the vault with the
   desktop app or `vault add`.

## Passkeys

A passkey replaces a website's password with a key kept in your vault. You
sign in by approving it in a Secret Vault window instead of typing a password.
This is new: keep another way into any account you try it with.

### Before you start: set up a security key, Touch ID or Windows Hello

A passkey is as safe as the vault that holds it, so Secret Vault keeps
passkeys only once your vault is protected by more than the master password.
Until then the **Passkeys** switch in the extension's **Settings** is greyed
out, with a note saying what to set up. What counts differs by system:

| System | What turns passkeys on |
| --- | --- |
| Linux | A security key (FIDO2) or phone added as an unlock method. Unlocking with your login password or fingerprint (polkit) does not count, because it is not tied to the vault's keys. |
| Windows | A security key or phone, or quick unlock with Windows Hello turned on. |
| macOS | A security key or phone, or quick unlock with Touch ID turned on. |

To set one up:

- **Security key:** follow [Add a security key](02-unlocking.md#add-a-security-key-fido2).
- **Phone:** follow [Unlock with your phone](02-unlocking.md#unlock-with-your-phone).
- **Windows Hello:** follow [Quick unlock with Windows Hello](02-unlocking.md#quick-unlock-with-windows-hello-windows).
- **Touch ID:** follow [Quick unlock with Touch ID](13-macos.md#quick-unlock-with-touch-id).

Then close and reopen the extension's popup.

### Turn passkeys on

1. Open the extension and click **Settings** at the bottom.
2. Click the **Passkeys** switch. (It is greyed out, with a note, until a
   security key, Touch ID or Windows Hello is set up.)
3. Your browser asks to give the extension access to websites; allow it.
4. Reload pages that were already open.

To turn passkeys off, click the switch again.

### Create a passkey

1. On a website, choose to create a passkey (often under its security or
   sign-in settings).
2. A Secret Vault window opens. It names the website, the page that asked and
   the account. Check the website is the one you are on.
3. Type your master password to confirm it's you (some sites require it), or
   confirm with Touch ID or Windows Hello where you are asked to, and click
   **Create**.

### Sign in with a passkey

1. On the website, choose to sign in with a passkey.
2. In the Secret Vault window, pick the account and click **Sign in**.

### When the vault is locked

Secret Vault answers first, so you don't get your browser's own security key
prompt by mistake:

- With quick unlock open (Touch ID or Windows Hello), you are asked to
  confirm with it.
- Otherwise a Secret Vault window says *Unlock Secret Vault to use a passkey*.
  Type your master password and click **Unlock**. If your vault needs your
  security key, touch it when it blinks.

The website's request then goes on, and you are not asked a second time.

### Using your browser's own passkeys instead

Click **Use a security key or phone instead** in any Secret Vault passkey
window. The request goes to your browser, which can use a security key, your
phone or passkeys it keeps itself. Secret Vault also leaves to the browser:
requests where the website asks for a security key specifically, and every
request while passkeys are off.

### Manage passkeys

Saved passkeys are listed under **Passkeys** in the desktop app, where you
can delete them. Delete the passkey on the website too.

Passkeys sync with your vault. The phone apps keep them but can't use them
yet.

## Lock

Click the green lock at the top left of the popup. This locks the whole
vault, for every program, not only the browser.

## Open the Secret Vault app

Click the button at the top right of the popup (a box with an arrow). The
plugin starts the desktop app installed next to it. If it says the app was
not found, open Secret Vault yourself: this happens when the browser helper
and the app were installed in different places.

## Things to know

- When you unlock from the popup, your master password passes through the
  browser. Unlocking with `vault unlock` or the desktop app keeps it out of
  the browser entirely.
- To stop the browser using the vault, remove the extension. See
  [Unpair a program](08-troubleshooting.md#unpair-a-program) to also
  invalidate its pairing.
