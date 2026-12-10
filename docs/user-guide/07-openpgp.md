# 7. OpenPGP keys

OpenPGP is the standard behind GnuPG (`gpg`) and encrypted email. With
`vault pgp` the vault can hold your OpenPGP secret keys and do the signing
and decrypting itself, so the secret key never sits in `~/.gnupg`.

Use cases:

- **Encrypt a file** so only you, or only certain people, can open it.
- **Decrypt** files and mail encrypted to you.
- **Sign** a file or release so others can check it came from you, and
  **verify** other people's signatures.
- **Post-quantum protection** for things that must stay secret for many
  years: new keys are post-quantum unless you ask for a classic one.

| | Linux | Windows | macOS |
|---|---|---|---|
| `vault pgp` | Yes (tested against GnuPG 2.4) | Yes | Yes |
| Desktop app: import, export, Encrypt and sign | Yes | Yes | Yes |

The vault must be unlocked for every command. Wherever a
command takes a `FILE`, leaving it out reads standard input; leaving out
`-o OUT` writes to standard output.

## 1. Make or import a key

**In the desktop app:** press **New item**, then **OpenPGP key**. Type
your **Name** and **Email** (for example "Alex Example" and
alex@example.com; the email is optional but mail programs and git match
keys by it). **Title** is the name the key has in your vault and defaults
to the name you typed. **Post-quantum** is picked for you; pick
**Classic (not quantum-safe)** instead only if the people you exchange files
with use software that can't read post-quantum keys yet, such as GnuPG 2.4
or Thunderbird (see [Which kind of key](#which-kind-of-key)). Then press
**Make key**. See [Make a new key](05-desktop-app.md#make-a-new-key).

**Or on the command line. A post-quantum key** (the default):

```sh
vault pgp new me 'Alex Example <alex@example.com>'
```

`me` is the title you use for the key in later commands. (`--pq` is still
accepted and changes nothing.)

**A classic key**, which works with GnuPG, Thunderbird and every current
OpenPGP program:

```sh
vault pgp new me-v4 'Alex Example <alex@example.com>' --classic
```

It prints a warning first: "not quantum-safe: messages encrypted to this key
could be read by a future quantum computer".

**Or import an existing secret key** exported from GnuPG
(`gpg --export-secret-keys --armor alex@example.com > old.asc`):

```sh
vault pgp import old old.asc
```

You are asked for the key's passphrase once; the vault then keeps it
without one, protected by the vault's encryption. Delete `old.asc`
afterwards.

The vault only keeps secret keys on Curve25519: Ed25519 for signing, X25519
(Curve25519) for encryption, and the post-quantum keys built on them. Keys of
other kinds are refused with a message, because the library code the vault
would use for them can leak timing information about the secret key:

| Secret key kind | Can you import it? |
| --- | --- |
| Ed25519 / Curve25519 (GnuPG's default since 2.3, and `vault pgp new --classic`) | Yes |
| Post-quantum ML-DSA-65+Ed25519, ML-KEM-768+X25519 (`vault pgp new`) | Yes |
| RSA, DSA, ElGamal | No |
| NIST P-256, P-384, P-521, brainpool, secp256k1 | No |
| Ed448, X448 | No |

This is the same on Linux, Windows and macOS. If your old key is refused,
make a new one with `vault pgp new` and tell your contacts its fingerprint.
You can still **encrypt to** and **check signatures from** other people who
use any of these kinds: only the secret half is limited. To find out what
kind your GnuPG key is, run `gpg --list-secret-keys`: `ed25519` and `cv25519`
can be imported; `rsa3072`, `nistp256`, `ed448` and similar cannot.

**Import in the desktop app:** **SSH and PGP keys**, then the **▾** next to
**New SSH key**, then **Import OpenPGP key**. Give the `.asc` file and type
the passphrase when asked. See
[Import a key you already have](05-desktop-app.md#import-a-key-you-already-have).

List keys with `vault pgp ls`.

## 2. Share your public key

```sh
vault pgp pub me > me.asc
```

Send `me.asc` to people who should write to you or check your signatures,
or upload it to a key server or your website. It contains no secret. In
the desktop app, select the key under **SSH and PGP keys** and press
**Copy public key** to copy the same armored block.

Keep the public keys (*certificates*) other people send you as files, for
example `friend.asc`, or import them with `vault-gpg --import friend.asc`
([chapter 9](09-gpg-programs.md#5-other-peoples-public-keys)). They are not
secret, so the vault itself does not store them.

### Keys made before 0.2.0-beta.1: add algorithm preferences

Keys the vault made before version 0.2.0-beta.1 do not say which hash and
cipher algorithms they prefer. GnuPG then signs mail to you with SHA-1,
which Thunderbird refuses as an invalid signature. `vault pgp ls` marks
such keys with "no algorithm preferences". Fix one with:

```sh
vault pgp update-prefs me > me.asc
```

It adds the preferences (SHA-512, SHA-384, SHA-256; AES-256, AES-192,
AES-128) to the key's self-signatures and prints the updated public key.
It is the same key, with the same fingerprint, so nothing else changes:
just send `me.asc` again to the people and programs that have the old one
(in Thunderbird, import it again as in
[chapter 9, step 3](09-gpg-programs.md#step-3-give-thunderbird-your-public-key)).
Running it on a key that already has preferences changes nothing. Same on
Linux, Windows and macOS.

## 3. Encrypt

**In the desktop app:** use the **Encrypt and sign** page under Tools. See
[Encrypt and sign](05-desktop-app.md#encrypt-and-sign).

```sh
vault pgp encrypt -R friend.asc -r me letter.txt -o letter.txt.asc
```

- `-R FILE` encrypts to someone's certificate file. Repeat it for several
  people.
- `-r KEY` encrypts to a key in the vault, by title or ID. Add `-r me` so
  you can still read what you sent.
- `--sign me` also signs the message.
- `--binary` writes binary output instead of ASCII text.

To encrypt a file just for yourself:

```sh
vault pgp encrypt -r me secrets.tar -o secrets.tar.asc
```

## 4. Decrypt

**In the desktop app:** use the **Encrypt and sign** page under Tools. See
[Encrypt and sign](05-desktop-app.md#encrypt-and-sign).

```sh
vault pgp decrypt letter.txt.asc -o letter.txt
```

The vault tries each of its keys that the message may be for; you do not
need to say which. If the key asks for confirmation, approve the window
`vaultd` opens.

## 5. Sign and verify

**In the desktop app:** use the **Encrypt and sign** page under Tools. See
[Encrypt and sign](05-desktop-app.md#encrypt-and-sign).

Make a detached signature (a separate `.asc` file next to the original):

```sh
vault pgp sign me release.tar.gz -o release.tar.gz.asc
```

Check someone's signature:

```sh
vault pgp verify release.tar.gz.asc -R friend.asc release.tar.gz
```

Verify checks against the certificates you give with `-R` and against the
keys in the vault.

## Approve each use

Like SSH keys, OpenPGP keys ask before every signature and decryption.
`vaultd` does the work first, then opens a window naming the key, the
purpose and the program asking; the result is released only if you press
**Allow**. Encrypting (without `--sign`) and verifying use no secret key and
never ask.

```sh
vault pgp confirm me off     # stop asking for this key; `on` turns it back on
```

or untick **Ask before each use** on the key in the desktop app, or create
the key with `--no-confirm`. When several keys could decrypt a
message, keys that need no confirmation are tried first.

## Which kind of key

| | Post-quantum (default) | Classic (`--classic`) |
|---|---|---|
| Format | OpenPGP v6 (RFC 9580) | OpenPGP v4 |
| Signing | ML-DSA-65 + Ed25519 | Ed25519 |
| Encryption | ML-KEM-768 + X25519 | Curve25519 |
| Who can use it | Programs with RFC 9980 support (Sequoia's PQC builds, rPGP). GnuPG 2.4 cannot import it. | GnuPG, Thunderbird, Sequoia, everything current |

The post-quantum algorithms are paired with classic ones, so a key stays
secure as long as either half holds. Many recipients' software can't use
post-quantum keys yet, which is why the classic kind is still there: keep a
classic key for those people, and use the post-quantum key for yourself (for
example, encrypting your own long-term archives) and for people whose
software supports it.

Classic keys are labelled **Not quantum-safe** in `vault pgp ls`, `vault ssh
ls`, `vault ls` and the desktop app, with one line saying why. SSH keys and
passkeys carry the same label: their algorithm is set by the other side's
standard (OpenSSH, websites' WebAuthn), which has no post-quantum choice yet.

## Using it for email

- **NeoMutt and Mutt**: use `vault-gpg`, which answers mail programs the
  way `gpg` does. See [chapter 9](09-gpg-programs.md#4-neomutt-and-mutt).
- **Other mail programs you can script** (aerc, your own scripts): call
  `vault-gpg` like `gpg`, or `vault pgp encrypt`, `decrypt`, `sign` and
  `verify` directly.
- **Thunderbird**: set your vault key up as an "external GnuPG key" with
  `vault-gpg` in place of GnuPG, and Thunderbird signs and decrypts with it
  without ever holding the secret key. See
  [chapter 9](09-gpg-programs.md#6-thunderbird). (You could instead import a
  copy made with `vault pgp export`, but that copy is then protected by
  Thunderbird, not by the vault.)
- **Evolution and KMail**: not connected yet.

## Export a secret key

**In the desktop app:** open the key and press **Export private key**. See
[Export a private key](05-desktop-app.md#export-a-private-key).

```sh
vault pgp export me > me-secret.asc
```

You must prove an unlock method again (password by default, or `--fido2`,
`--tpm`, `--recovery`). The key is written without a passphrase: protect
the file and delete it when done.

## Limits

- Messages and files up to 16 MiB.
- Decrypting does not check a signature inside the message; verify detached
  signatures with `vault pgp verify`.
- Certificates of other people are files, not vault items
  (`vault-gpg --import` keeps them in one folder for you).
- No key expiry, revocation certificates or subkey management yet.
- Only Curve25519-based secret keys (see [Make or import a
  key](#1-make-or-import-a-key)). A key of another kind imported with an
  older version keeps working; replace it when you can.
- The desktop app can make OpenPGP keys and copy their public key, but
  importing, exporting, encrypting, decrypting and signing still use
  `vault pgp` (or `vault-gpg`, [chapter 9](09-gpg-programs.md)).
