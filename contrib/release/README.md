# Release scripts and the release signing key

- `bump.sh`, `version.sh`, `release.sh`, `notes.sh`: making a release, see
  [docs/user-guide/11-versions-and-upgrades.md](../../docs/user-guide/11-versions-and-upgrades.md#for-maintainers-making-a-release).
- `notices.py`, `licences/`: the third-party notices that ship with it.
- `release-signing.pub`: the public release signing key, built into `vault`.

## The release signing key

Each release's `SHA256SUMS.txt` is signed with a hybrid ML-DSA-65 + Ed25519
key (brief section 11, threat model A6): the release workflow writes
`SHA256SUMS.txt.sig`, and `vault verify-release` checks it with the public key
in `release-signing.pub`, which is compiled into the program. Both halves
must verify. The key is one 32-byte seed from which both signing keys are
derived, like a sharing identity (docs/format.md 3.2); signatures use their
own context, `secret-vault/release/v1`, so they can never pass as sharing
signatures. The Android APK keeps Android's classical signature (EC/RSA, the
only kinds Android accepts); `SHA256SUMS.txt.sig` covers it too.

Until the key is set, `release-signing.pub` holds `PLACEHOLDER`, `vault
verify-release` refuses to run, and the release workflow publishes without a
signature and shows a warning.

### One-time setup (the owner, on their own computer)

1. Build `vault` and make the key. The seed goes to a new file only you can
   read; the public key goes to stdout:

   ```sh
   cargo build --release --locked -p vault-cli
   target/release/vault release-key new --out ~/secret-vault-release.seed \
       > contrib/release/release-signing.pub
   ```

   It prints the key's SHA-256 fingerprint on the terminal; note it.

2. Put the seed in the secret RELEASE_SIGNING_SEED of the protected
   `release` environment (see below), reading it from the file so it never
   appears on the command line or in shell history:

   ```sh
   gh secret set RELEASE_SIGNING_SEED --env release --repo nishantnkumar-cell/PasswordVault \
       < ~/secret-vault-release.seed
   ```

3. Keep an offline copy of the seed (for example in your vault, or on paper
   in a safe), then delete the file: `shred -u ~/secret-vault-release.seed`
   (macOS: `rm -P`). Anyone with the seed can sign releases.

4. Commit `contrib/release/release-signing.pub` through a pull request
   (`git add contrib/release/release-signing.pub && git commit -m "Set the release signing key"`).
   From then on every `vault` built from `main` can check releases.

5. Check the secrets without publishing: once that is merged, run the
   **Release signing dry run** workflow
   (`gh workflow run release-signing-dry-run.yml --repo nishantnkumar-cell/PasswordVault`).
   Run it from `main` (it refuses any other branch). It signs a dummy file
   with RELEASE_SIGNING_SEED and verifies it with the committed key, and builds and signs the Android APK with the Android
   secrets and checks it with `apksigner`.

### The `release` environment

The signing secrets (RELEASE_SIGNING_SEED, ANDROID_KEYSTORE_BASE64,
ANDROID_KEYSTORE_PASSWORD, ANDROID_KEY_ALIAS) are kept in a GitHub
**environment** named `release`, not as repository secrets. The environment
is limited to the `main` branch and `v*` tags (Settings > Environments >
release > Deployment branches and tags), so a workflow run from any other
branch, or from a pull request, cannot read them. Only the jobs that sign
(`android` and `publish` in release.yml, and the two jobs of the dry run) use
`environment: release`. The dry run also refuses to run unless started from
`main`. To move secrets that are still repository secrets, set each one
again with `gh secret set NAME --env release ...`, then delete the repository
copy with `gh secret delete NAME`.

### How CI uses it

Within those jobs each secret reaches only the one step that needs it,
through that step's `env:`. The keystore and the seed are written to a file
under `$RUNNER_TEMP` with `umask 077`, removed by a `trap ... EXIT` even when
the step fails, and the variable is unset. The `publish` job takes `vault`
from the release's own Linux tarball and runs
`vault release-key sign SHA256SUMS.txt --seed-file FILE`, which refuses a seed
whose public key is not the committed one, then checks every download with
`vault verify-release SHA256SUMS.txt SHA256SUMS.txt.sig --all`.

### Changing or losing the key

A new key means a new `release-signing.pub`, so only `vault` builds made after
that can check releases signed with it. If the seed leaks, make a new key
(steps 1 to 5), say so in the release notes, and point users at the
attestation (`gh attestation verify`) for the first release with the new key.
