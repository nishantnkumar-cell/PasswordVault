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
| Android only | PRF, largeBlob, related origin requests, Digital Asset Links, the privileged-browser list (below) |
| Both phones | Import and export of the Credential Exchange Format (CXF) file, in the shared Rust core (`passkeys_import_cxf`, `passkeys_export_cxf`) |
| Not yet | iPhone and iPad extensions, requests from cross-origin frames, the system's own CXF transfer screens (Android and iOS "import from another password manager") |

The signing code is a small module on the `p256` crate the SSH agent already
uses. `passkey-authenticator` (1Password, 0.5.0) was considered: it needs an
older second copy of `p256` and adds a CBOR/COSE stack for what is two fixed
structures here.

## Extensions, origins and moving passkeys (phones)

All of this is ES256 and **not quantum-safe**, like the rest of this page.

- **PRF**: the salt is hashed as WebAuthn prescribes (`SHA-256("WebAuthn PRF" || 0x00 || salt)`)
  and keyed with a per-passkey secret, `HKDF-SHA256(private key, "secret-vault/passkey/prf/v1/credRandom")`
  (HMAC-SHA256, as in CTAP `hmac-secret`). It is stable and the same on every
  device that holds the passkey, with no change to the vault format. The
  per-passkey secret is derived, not random as in a hardware key, so values
  differ from what another authenticator would give for the same passkey.
- **largeBlob**: up to 4096 bytes kept as a hidden field named `largeBlob` on
  the passkey item, so it syncs. Reading and writing are answered through
  Credential Manager's `largeBlob` result.
- **Digital Asset Links**: before an Android app makes or uses a passkey for a
  website, the website's `https://<site>/.well-known/assetlinks.json` must list
  the app's package and all its signing certificates under
  `delegate_permission/common.get_login_creds`. Without it the request is
  refused (it used to be accepted).
- **Which browsers may name a page**: Android gives a page's origin only to
  apps the provider trusts. A bundled copy of Google's list of privileged
  apps (release signatures only, `res/raw/privileged_apps.json`) is passed to
  `getOrigin`. A release build refuses other browsers; a debug build trusts any
  caller Android lets set an origin, for testing. The list is a snapshot: new
  browsers appear only with an app update.
- **Related origin requests**: a page on another site may use a relying party
  when `https://<rpId>/.well-known/webauthn` lists its origin (at most five
  registrable-domain labels count, HTTPS, no redirects). Implemented in
  `related_origin_allowed` and tested on the Rust side.
- **CXF**: export writes every passkey into a Credential Exchange Format 1.x
  file (`passkey` credentials, PKCS#8 key). The file holds the keys in plain
  text; the apps must say so and tell the person to delete it. Import keeps
  only ES256 keys, skips what it cannot read, and ignores credential IDs the
  vault already has.

**What has not been tried**: PRF and largeBlob from a third-party provider
depend on the browser passing the extension through Credential Manager;
Chrome's support has changed between releases and was not checked on a phone
here. The iPhone has none of these; the CXF functions are in the shared core
but have no screen yet on either phone.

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
- Moving passkeys to or from another password manager works only through a
  CXF file (shared core; no phone screen yet). Keep a second way into
  important accounts.

The threats are listed in [threat-model.md](threat-model.md#a9-websites-passkeys).
