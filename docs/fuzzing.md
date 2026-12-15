# Fuzzing

Coverage-guided fuzzing (cargo-fuzz, libFuzzer) of every parser that reads
input an attacker can influence: a vault file from a sync folder, a request
on a socket, a message from a browser extension, a key file a user imports.
The targets live in `fuzz/`, a crate outside the main workspace because it
needs a nightly compiler.

| Target | What it feeds |
| --- | --- |
| `vault_file` | `ParsedVault::parse`: a vault file from disk or a sync folder |
| `item_format` | item, identity and parked-key encodings inside a vault, TOTP URIs, origins, release checksum lists |
| `ipc_frame` | frames read by `vaultd` (requests) and by clients (replies) |
| `ssh_agent` | SSH agent messages: framing, `session-bind`, the signing purpose text |
| `sync_wire` | cloud sync: join links, the server's JSON answers, its certificate authority |
| `key_import` | OpenPGP secret keys and OpenSSH key files a user imports |
| `native_message` | browser native messaging: length framing, JSON requests, passkey create/get |
| `import_bitwarden` | a Bitwarden JSON export |
| `import_csv` | a browser password CSV |
| `qr_image` | a picture of a QR code ("Add Code" from an image) |

## Run one

```sh
rustup toolchain install nightly
cargo install cargo-fuzz
cd fuzz
cargo +nightly fuzz run ssh_agent -- -max_total_time=60
```

Seeds are in `fuzz/corpus/<target>/` (small valid and almost-valid inputs).
libFuzzer adds what it finds there. A crash is saved to
`fuzz/artifacts/<target>/`; replay it with
`cargo +nightly fuzz run <target> artifacts/<target>/<file>`, then fix the
parser and keep a regression test next to it.

## In CI

The `Fuzz` workflow runs every target:

- on pull requests that change `crates/`, `fuzz/` or `Cargo.lock`: 60 seconds
  per target, as a smoke test;
- every night: 10 minutes per target;
- on demand (Actions, "Run workflow"): any number of seconds.

A crash fails the job and the input is uploaded as the `crash-<target>`
artifact.

## Adding a target

1. Make the parser reachable. A binary-only crate can be included with
   `#[path = "../../crates/<crate>/src/main.rs"] mod host;` (see
   `native_message`); a function that is private can get a `#[doc(hidden)]`
   entry point (see `vaultd::ssh::fuzz_parse`).
2. Add `fuzz/fuzz_targets/<name>.rs`, a `[[bin]]` in `fuzz/Cargo.toml`, a few
   seeds in `fuzz/corpus/<name>/` (`git add -f`, the folder is ignored for
   the files libFuzzer generates), and the name to the matrix in
   `.github/workflows/fuzz.yml`.
