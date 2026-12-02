# Passkeys

Keeping websites' passkeys in the vault, so they sync with it and can be used
from the browser extension and the phone apps.

> **New and being tested.** On computers the browser extension can make and
> use passkeys (build order steps 1 to 3). The phone apps keep passkey items
> but do not show or use them yet.

This is not the [phone passkey that unlocks the
vault](user-guide/02-unlocking.md): that one is a credential the vault uses.
The credentials here belong to websites and are kept inside the vault.

## What is supported

| | |
| --- | --- |
| Algorithm | ES256 (P-256), which WebAuthn sites are expected to accept |
| Attestation | `none`: a website cannot tell which program holds the key |
| Signature counter | Always 0: copies on several devices cannot share one |
| Flags | Backup eligible and backed up, because the vault syncs |
| Discoverable | Every credential, so sign-in without typing a username works |
| Not yet | Extensions (PRF, largeBlob), related origin requests, requests from cross-origin frames, import and export between password managers |

The signing code is a small module on the `p256` crate the SSH agent already
uses. `passkey-authenticator` (1Password, 0.5.0) was considered: it needs an
older second copy of `p256` and adds a CBOR/COSE stack for what is two fixed
structures here.

## Storage

Each passkey is **its own item**, never part of a login. Versions that do not
know passkeys cannot read the item, so they leave it out of their lists and
keep it unchanged through saves and merges
(`an_item_of_an_unknown_kind_is_hidden_and_kept`). A passkey inside a login
would instead hide the login and its password from them.

Deleting a passkey puts it in the trash like any item. The private key is
never sent to a client: the apps show the website, the account and the date.

## Who decides what

On a computer `vaultd` does the work; the extension only carries messages.

1. The extension takes the page's origin from the browser, never from the
   page, and sends it with the request.
2. `vaultd` decides which relying party that origin may speak for
   (`passkey::relying_party`: `https` only, the host itself or a parent below
   the public suffix) and builds `clientDataJSON` itself.
3. `vaultd` shows its own window naming the website, the account and the
   program asking. Nothing is created or signed without it.
4. The key is saved to the vault **before** the website is answered, so a
   website never registers a key that was lost.

Passkeys are refused (and left to the browser) until the vault has a
`PasswordFido2` slot (security key or phone), or, on Windows and macOS,
quick unlock with Windows Hello or Touch ID is on (`Daemon::passkeys_ready`,
reported as `StatusInfo::passkeys_ready`). Linux's polkit check does not
count: it proves someone is at the desk but is not tied to the vault's keys.
While the vault is locked, `vaultd` unlocks first (quick unlock where it is
open, otherwise the passkey window with `--passkey unlock`) rather than let
the extension fall back to the browser; that unlock counts as verification.

The window asks for the master password or the platform check (Windows Hello,
Touch ID, fingerprint). Only then is the user reported as *verified*; a plain
Allow reports *present* only.

On phones the operating system names the website (iOS passkey provider in the
AutoFill extension, Android 14+ credential provider) and the app unlocks with
Face ID, Touch ID or fingerprint.

## The browser extension

Browsers give extensions no way to be a passkey provider, so the extension
replaces `navigator.credentials.create` and `get` in the page. That needs a
script on every website, so it is **off until the user turns it on** and the
browser grants access to all sites.

- The page script is untrusted: it only passes requests to the extension's
  isolated content script. Origin and permission checks happen outside the
  page.
- A page or frame whose Permissions-Policy forbids passkeys keeps them
  forbidden.
- Anything the vault does not handle (another algorithm, "use a security key
  or phone instead", a locked or unreachable vault) goes to the browser's own
  implementation. Cancel in the vault's window fails the website's request, as
  cancelling the browser's would.
- Firefox does not tell extensions a page's Permissions-Policy, so there a
  top page that forbids passkeys for itself is not detected.
- A site's "this device only" or security-key request goes to the browser
  untouched.

## Build order

1. Signing, relying-party checks and this design (`vault_core::passkey`).
2. Item type, `vaultd` requests, approval window, lists in the desktop app and
   CLI.
3. Browser extension.
4. iPhone and iPad: the AutoFill extension is a passkey provider
   (`ProvidesPasskeys`, iOS 17 `ASPasskeyCredentialRequest`); the app
   publishes `ASPasskeyCredentialIdentity` entries with the password ones.
5. Android: `PasskeyProviderService` (androidx.credentials provider, Android
   14+) answers Credential Manager; `PasskeyActivity` unlocks, asks and
   answers. A browser's origin and `clientDataHash` are used as given (only
   privileged callers can set them); an app's origin is
   `android:apk-key-hash:` and its signing certificate's SHA-256, and the
   provider builds `clientDataJSON` itself.

Both phones call `VaultSession::passkey_create`, `passkey_sign`,
`passkeys_for` and `passkey_identities` (crates/vault-mobile/src/passkeys.rs).
The operating system has checked the website and passes the relying party ID
and the hash of `clientDataJSON`; the vault still checks the passkey's own
relying party before signing, and saves a new passkey before answering.
6. System-wide providers for Windows and macOS, later. Linux has no system
   passkey interface.

## Limits to tell users

- A passkey in a synced vault is as safe as the vault: whoever can unlock it
  can sign in.
- Passkeys cannot yet be moved to or from another password manager. Keep a
  second way into important accounts.

The threats are listed in [threat-model.md](threat-model.md#a9-websites-passkeys).
