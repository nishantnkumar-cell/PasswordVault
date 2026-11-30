# Desktop app

`vault-gui` is a window onto `vaultd`. It holds no keys and reads no vault
file: everything goes through the daemon's socket as a paired client with
full scope, like the CLI.

## Build and run

    cargo run -p vault-gui

It needs a running `vaultd` (see vaultd.md) and, on Linux, a desktop with
X11 or Wayland and OpenGL (libGL, libxkbcommon-x11). To show it in the app
menu, install `contrib/desktop/dev.passwordvault.app.desktop` to
`~/.local/share/applications/` and put `vault-gui` on your PATH.

Like vaultd, it runs on Linux, Windows and macOS. On macOS, `contrib/macos/package.sh` bundles it as `Secret Vault.app` with `vault-prompt` and `vault-native-host` next to it in `Contents/MacOS/`.

## What it does

- First run with no vault: choose a master password, then the recovery code
  is shown once.
- First run with a vault: pair by proving any unlock method once, or press "Ask for approval" and allow it in the window vaultd opens. The token
  goes to `$XDG_CONFIG_HOME/vault/desktop-token` (0600), separate from the
  CLI's so either can be revoked alone. `VAULT_SOCKET` and
  `VAULT_DESKTOP_TOKEN_FILE` override the paths.
- Unlock with a password, password + security key, password + TPM, or the
  recovery code. Ctrl+L locks.
- Three columns once unlocked: a sidebar (status, filters for logins,
  one-time codes and keys, tools, Lock), the item list, and the item.
- Ctrl+K opens a command palette: find an item and press Enter to copy its
  password, or run an action (copy user name or code, new item, generate,
  import, unlock methods, lock). See
  [the user guide](user-guide/desktop-window-and-palette.md).
- Items: search, view, copy username, password or one-time code, show the
  password, add, edit (websites with match mode and http opt-in, TOTP secret
  or `otpauth://` link, notes), delete after a confirmation.
- Add code (One-time codes > **Add code**, New item > One-time code, or the
  palette): paste a setup key or `otpauth://` link, or read the QR code from
  an image (path field or a file dropped on the window; `vault_import::qr`,
  pure Rust `rqrr` + `image`). Shows the current code, then saves a new
  login (`PutItem`) or reads the chosen login and saves it back with the
  code (`GetItem`, then `PutItem`), so nothing else on it changes.
- Keys: **New item → SSH key / OpenPGP key** (or the palette's "New SSH
  key" / "New OpenPGP key") opens a form that sends `GenerateKey` or
  `GeneratePgpKey`, so the key is made inside `vaultd` and only its public
  half ever reaches the app. SSH: title, Ed25519 or ECDSA P-256. OpenPGP:
  name, optional email (user ID `Name <email>`), optional title (defaults to
  the name), classic v4 or post-quantum v6. "Ask before each use" is ticked
  by default. Importing and exporting keys stay in the CLI.
- Password generator, import (Bitwarden JSON, browser CSV) and unlock
  methods (list, add any kind, remove with a confirmation). Revoking with key
  rotation stays in the CLI: `vault revoke`.

## Safety

- Slow calls (Argon2, a key waiting for a touch) run on a worker thread so
  the window never freezes; one call at a time, in order.
- The app polls status every 2 seconds without its token, which does not
  count as activity, so the daemon's idle lock still fires and the window
  follows it.
- When the vault locks (button, idle, suspend, another client) the window
  drops every item, open detail, edit form, TOTP code and generated
  password it held.
- A copied secret is cleared from the clipboard after 30 seconds, on lock
  and on exit, unless something else was copied since. On Windows and macOS
  it is also marked to stay out of clipboard history and cloud sync; on Linux
  it carries KDE's password hint.
- Copies made by egui's own widgets (Ctrl+C in a field or on a label) are
  intercepted and go through the same path; selections are not put in the
  X11/Wayland primary selection. Paste reads the system clipboard (eframe's
  `clipboard` feature).
- The recovery code box shows what is typed unless hidden, and puts the
  dashes in itself (`vault_core::group_recovery_input`).
- Secrets typed or shown pass through egui's text layout, which keeps its own
  short-lived copies that are not zeroized. This is the same limit as any
  toolkit; keep the window locked when you leave it.

## Tests

    cargo test -p vault-gui

They drive the real window headless through its accessibility tree
(egui_kittest) against an in-process daemon on a real socket: create, pair a
second window, unlock with a wrong then right password, add with a generated
password, copy, show, search, sidebar filters, the command palette (copy by
Enter, arrow keys, Escape, lock), lock (clipboard cleared, items dropped),
import, add a TOTP seed, reject a bad seed, add codes from a key, a link and a
QR screenshot, delete, add a recovery slot, a
stale token, idle lock, a missing daemon, and making an SSH and an OpenPGP
key from the New item menu.
