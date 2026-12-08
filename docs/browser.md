# Browser autofill

Two parts: the extension in `extension/` (Manifest V3, Chrome, Chromium, Edge and Firefox 128+) and `vault-native-host`, which the browser starts over native messaging and which relays to `vaultd`.

## Install (Linux)

```sh
cargo install --path crates/vault-native-host
```

Load the extension unpacked: `chrome://extensions`, Developer mode, Load unpacked, pick `extension/`. Copy the extension ID it shows, then:

```sh
vault-native-host --install <EXTENSION_ID> [autofill@passwordvault.dev]   # second ID for Firefox
```

This writes `dev.passwordvault.host.json` into the browsers' `NativeMessagingHosts` folders, allowing only that extension to start the host. On macOS those are under `~/Library/Application Support/` (`Google/Chrome`, `Chromium`, `Microsoft Edge`, `Mozilla`); the host itself is in `Secret Vault.app/Contents/MacOS/`.

Then open the extension and press **Connect**: vaultd opens a window asking you to allow "browser" with autofill access. That gives the host an autofill-only token. Without a desktop, run `vault-native-host --pair --password` in a terminal instead.

## How a fill happens

1. You open the popup or press Ctrl+Shift+L. Either is a user gesture; nothing is ever filled on page load.
2. The background script reads the page origin from the browser's tab data. It accepts messages from its own popup, and from pages only as described under passkeys and the page helper below.
3. The host asks `vaultd` for logins that may be filled on that origin (`docs/items.md`, origin policy). The keyboard command fills only when exactly one matches.
4. On Fill, `vaultd` releases the username and password only if the item is bound to that origin (`GetForFill`). The host's token cannot list, export or edit items.
5. The fill function is injected into the top frame and into child frames whose URL has the same origin. It checks the frame's origin again, then fills only the first visible password field and the visible text field before it. Hidden, zero-size, off-screen, transparent, disabled and read-only fields are skipped.

If the page itself has no visible login form but contains https frames from other sites, the popup names each frame's site and fills there only when you pick one; the browser then asks you to grant the extension access to that site, which is removed again right after the fill. The item is still released only for the tab's own site.

TOTP codes, usernames, passwords and generated passwords are copied to the clipboard from the popup, which clears it after 30 seconds if it is still open.

## Cards and addresses

On an `https` page the popup also offers cards and addresses, but only when the page has fields for them: a card number field for cards, a name or address field for addresses. The extension finds fields by their `autocomplete` attribute (`cc-number`, `cc-exp`, `given-name`, `postal-code` and so on) and otherwise guesses from the field's name, id, placeholder and label (`lib/form-inject.js`).

- **Cards** are not bound to sites, so the origin check that protects logins cannot protect them. Instead `vaultd` opens its confirmation window (the same `vault-prompt` used for pairing) naming the card, the page's origin and the program asking, and releases the card only on Allow. The browser's token therefore cannot read cards without you seeing it. The window may close the popup; the fill still completes. Without a desktop (`--no-prompt`, or a daemon running as its own user) cards cannot be filled.
- **Addresses** fill without a window, and only into empty fields, so they never overwrite what you typed.
- Both are released only for `https` origins, without the item's notes or custom fields, and filled only into the page's top frame after the frame's origin is checked again. Card fields inside a payment provider's own frames (common with Stripe and similar checkouts) are not filled yet.

## Search, suggestions and save offers

These need more than the popup's user gesture, so each is a setting that is
off until the user turns it on (`FEATURES` in `lib/policy.js`, kept in
`storage.local`; the phishing warnings below are the exception). The first one turned on asks for access to all websites
(`https://*/*` and `http://localhost/*`); turning the last one off gives that
access back. Only what is on is registered in pages.

- **Search** (`SearchForFill`) answers summaries only: titles, usernames and
  addresses of logins, at most 50. Filling one that is not bound to the page
  (`GetForFillElsewhere`) goes through `vaultd`'s window, like a card, and
  releases only the username and password, for an `https` page.
- **The page helper** (`lib/page-helper.js`, isolated world, top frame) only
  reports "a login field has the focus" and "this form is being sent" (the
  username and the new password). It never receives a saved secret. The list
  under a field (`suggest.html`) and the save panel (`save.html`) are the
  extension's own pages in a frame the page cannot read; the background
  script accepts their messages by their extension URL and the tab the
  browser names, and fills through the same injected function as the popup.
- **Save offers**: the background script keeps the login for that tab for two
  minutes and offers it on the next page of the same origin (or on the same
  page after 1.5 s, for one-page apps). Nothing is offered when the vault is
  locked or already holds that username and password. `SaveLogin` adds a new
  login bound to the page's origin at once; a new password for a saved
  username is changed only after `vaultd`'s window, with the old one kept in
  the item's history. Plain `http` is refused except on `localhost`.
- "Not on this site" and "Never for this site" are lists of origins in
  `storage.local`.

## Phishing defence

`vaultd` makes the decisions (`crates/vaultd/src/phishing.rs`); the extension
only shows them. The setting **Phishing warnings** (`warnings` in
`FEATURES`) is the one that starts on; it uses the access to websites the
other settings ask for and does not keep that access by itself.

- **Page check** (`CheckPage`, host message `check`): the background script
  sends the tab's origin and URL path, both from the browser. `vaultd`
  compares the page's registrable domain (eTLD+1, the `psl` crate) with
  those of every saved login. A page with a login saved for exactly its
  origin, or on a saved registrable domain over `https`, passes. Otherwise
  it is a **lookalike** of a saved site when its own label (the part before
  the public suffix):
  - has the same UTS #39 skeleton (`unicode-security`), after lowercasing
    and reading `0` as `o`, `1` and `i` as `l` and `rn` as `m`
    (`xn--pple-43d.com`, `paypa1.com`, `rnicrosoft.com`): *confusable*;
  - mixes alphabets beyond UTS #39's highly restrictive level and is within
    two edits of the saved label: *mixedScript*;
  - is within one edit (labels of 5 to 7 letters) or two (8 or more) of it,
    counting a swap of neighbours as one: *typo*. Labels of four letters or
    fewer allow no edits;
  - or the saved registrable domain appears in front of the page's own
    (`paypal.com.evil.example`), the saved label (five letters or more) is
    one hyphen-separated word of a label in front of it or of the page's own
    label (`accounts-google.com.example`, `paypal-secure.com`), or a path
    segment is the saved domain (`/www.paypal.com/`): *brandElsewhere*.

  A label that equals the saved one under another suffix (`amazon.de` for
  `amazon.com`) is not a lookalike. Failing those, a bare IP address host, a
  plain `http` page (other than `localhost`), or an `xn--` label that mixes
  alphabets is flagged on its own. The answer names the saved registrable
  domain and the kind.
- **Enforcement**: `GetForFill` and `TotpForFill` refuse a flagged page
  unless the item has a URL with exactly the page's origin, and
  `GetForFillElsewhere` refuses any flagged page before its window opens, so
  a user cannot be talked into approving the fill phishing wants. A
  lookalike has no bound logins to begin with (origin policy); the check
  stops the search-and-fill path and states the reason.
- **Where it shows**: the popup puts the warning at the top of **This
  site**. With the page helper running, focusing a login field on a flagged
  page opens `warn.html` (once per page) instead of the suggestion list.
- **Password reuse** (`CheckReuse`, host message `reuse`): `lib/reuse-guard.js`,
  loaded with the page helper, starts a check only after a trusted `input`
  event (typing, pasting, dropping; never a page script's event or the
  extension's own fill), 800 ms after the last one, when the field still
  holds what that input left, for at least 6 characters, at most 5 times a
  page and 3 s apart. The background script allows 10 a tab per 10 minutes,
  2 s apart, and `vaultd` 10 a minute in all. The password travels like a
  save offer's (helper, background script, native host, `vaultd`), nothing
  more. `vaultd` keeps only its SHA-256 digest (zeroized on drop), hashes
  every saved login's password and compares digests with `subtle`'s
  constant-time equality, going through every login whether or not one
  matched. It answers the registrable domain of a login saved for another
  site with that password, or nothing when the same password is also saved
  for the page's own site.
- **What the page can learn**: the helper's answer is only `warn: true`.
  The text (*This is your password for paypal.com. Is this really
  paypal.com?*) is held by the background script for the tab and handed only
  to `warn.html`, the extension's page in a frame, by its extension URL; the
  page cannot read the frame. The page can see that a frame appeared, which
  says "this password is saved for some other site": the limits above keep
  that from being a guessing tool, and the page already holds what the user
  typed.
- **False positives**: companies with several names (`paypal-community.com`)
  and unrelated names a letter or two apart (between 5 and 7 letters one
  edit, longer two) are flagged. The warning blocks only filling; the user
  can still sign in by hand.

## Limits

- The master password typed into the popup passes through the extension and the host. Unlocking with `vault unlock` in a terminal avoids that.
- Passkeys work once turned on in the popup's Settings, which grants access
  to websites ([passkeys.md](passkeys.md)). Autofill-style passkey sign-in (conditional
  mediation) is left to the browser.

## Tests

`npm test` in `extension/` runs the policy, form-matching and phishing-warning tests (the last drive `background.js` with a stand-in browser and host). It needs Node.js 24 (the current LTS) or newer. `test/fill.browser.mjs` loads the extension in Chromium and checks that the login fill fills the real form and none of four decoy fields, and that card and address fills hit the right fields of a checkout form; it needs `playwright-core` and a full Chromium (see the file header).

`test/phishing.chromium.mjs` (run in CI) loads the extension with a stand-in native host that calls the page a lookalike of `paypal.com` and every typed password the one saved there. It checks that both warnings appear in `warn.html`, that the page can read neither the frame nor any mention of the site, and that a value the page sets itself (with its own `input` event) is never checked. The phishing patterns themselves are a table of real-world cases and true negatives in `phishing.rs`'s unit tests, and `vaultd`'s end-to-end tests check the refusals and the rate limit through an autofill token.
