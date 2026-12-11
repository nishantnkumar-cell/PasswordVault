# Reproducible Linux release builds

Status: **Designed**, not built. Index and shared building blocks: [README.md](README.md).

Anyone should be able to rebuild a Linux release from its git tag and get
**byte-identical** files, then check them against the release's
post-quantum-signed `SHA256SUMS.txt`. That turns "trust the build machine" into
"trust the source", which can be read.

Release signing (`SHA256SUMS.txt` + `SHA256SUMS.txt.sig`, ML-DSA-65 + Ed25519) is
being built in parallel on the branch `release-signing`. This design uses
it and assumes only: one `SHA256SUMS.txt` in `sha256sum` format, one detached
`SHA256SUMS.txt.sig` in that branch's format, and a published release public key
with a fingerprint in the README and in each release's notes.

## 1. User-visible behaviour

- Each release's notes say which files are reproducible (the Linux
  `.tar.gz`, `.deb` and Arch package, the recipient page and WASM of
  secure-send.md) and which are not (section 7).
- `contrib/release/verify-reproducible.sh v0.3.0` on any Linux machine with
  Docker or Podman: checks out the tag, builds in the pinned container,
  compares every Linux file with `SHA256SUMS.txt`, verifies `SHA256SUMS.txt.sig`, and
  prints `REPRODUCED` or a list of differing files (and runs `diffoscope` on
  them if installed).
- A CI job does the same on a second runner after every release (two
  independent builds must agree before the release is published).

## 2. Inputs that must be fixed

| Input | How it is fixed |
| --- | --- |
| Source | Git tag; the tree is exported with `git archive` (no `.git`, no untracked files); `SOURCE_DATE_EPOCH = git log -1 --format=%ct <tag>` |
| Rust toolchain | `rust-toolchain.toml` with an exact version (e.g. `1.9x.y`) and components; the release workflow stops using `dtolnay/rust-toolchain` with `stable` |
| Build environment | One container image pinned **by digest** (`docker.io/library/rust:<ver>-bookworm@sha256:…`), plus a `Dockerfile.release` that installs exact Debian package versions from `snapshot.debian.org` at a fixed date (pkg-config, libtss2-dev, libdbus-1-dev, dpkg-dev, the C toolchain); its own digest recorded in the repository |
| Crates | `cargo build --locked --offline` with `cargo vendor` output (the repository already vendors `ml-dsa`; the release build vendors everything into the container's build directory from `Cargo.lock`, checked by checksum) |
| Paths | `RUSTFLAGS="--remap-path-prefix=$PWD=/build --remap-path-prefix=$CARGO_HOME=/cargo --remap-path-prefix=$RUSTUP_HOME=/rustup"`; build directory always `/build` inside the container |
| Codegen | `Cargo.toml` has no `[profile.release]` today; add one with `codegen-units = 1` (removes one source of non-determinism in LLVM's partitioning), `strip = "symbols"`, `debug = 0`, `incremental = false` |
| Linker | `-C link-arg=-Wl,--build-id=sha1` (content-derived, stable) and no `-Wl,--hash-style` changes; C objects compiled with `-ffile-prefix-map=$PWD=/build` |
| Time, locale, user | `SOURCE_DATE_EPOCH`, `TZ=UTC`, `LC_ALL=C.UTF-8`, `umask 022`, builds as UID 1000 |
| Build scripts | Audit every `build.rs` in the dependency tree for timestamps, hostnames, absolute paths or randomness (`cargo metadata` + a grep job in CI); the project's own crates embed only `CARGO_PKG_VERSION` and the git commit |
| Packaging | `tar --sort=name --mtime=@$SOURCE_DATE_EPOCH --owner=0 --group=0 --numeric-owner --pax-option=exthdr.name=%d/PaxHeaders/%f,delete=atime,delete=ctime` then `gzip -n -9`; `dpkg-deb --root-owner-group --build` honours `SOURCE_DATE_EPOCH` for member times (dpkg ≥ 1.18.11 **(verify)**) and file order is sorted; Arch: `makepkg` with `SOURCE_DATE_EPOCH` in a pinned `archlinux` image by digest, `BUILDINFO` checked |
| File modes | Set explicitly (`install -m`), never inherited from the checkout |

## 3. Data formats

No new file formats. The verification script consumes:

```
SHA256SUMS.txt      : "<64 hex>  <file name>\n" per file, sorted by name
SHA256SUMS.txt.sig  : release-signing branch format (ML-DSA-65 || Ed25519 over SHA256SUMS.txt)
release.pub     : the release public key; fingerprint printed by the script
BUILDINFO.txt   : new, in each release: tag, commit, SOURCE_DATE_EPOCH, toolchain,
                  image digest, Dockerfile.release SHA-256, Cargo.lock SHA-256
```

`BUILDINFO.txt` is itself listed in `SHA256SUMS.txt`.

## 4. Keys and labels

None new. The signature check uses the release key and context defined on
the `release-signing` branch.

## 5. Protocol: the verify script

`contrib/release/verify-reproducible.sh TAG [--keep]`:

1. Fetch the release assets for `TAG` (`SHA256SUMS.txt`, `.sig`, `BUILDINFO.txt`,
   the Linux files) into a new empty directory.
2. Check `BUILDINFO.txt`'s commit against the tag and read the image
   digest from it (both are checked again by the signature in step 4).
3. `git archive TAG` → build in the pinned image (`docker run --network=none`
   after the vendor step; read-only root with a tmpfs build directory) with
   the exact commands of the release workflow (one script,
   `contrib/release/build-linux.sh`, used by both CI and verification). This
   build also produces `vault`, which contains the release-signature verifier
   (`vault release verify`, from the `release-signing` work).
4. **Verify `SHA256SUMS.txt.sig`** with the release public key pinned in the
   script and the README (fingerprint shown), using the `vault` just built
   from the tag's source, or an already-verified `vault` the person has. No
   downloaded binary is ever run.
5. `sha256sum` every produced Linux file; compare with the matching lines
   in `SHA256SUMS.txt`.
6. Print `REPRODUCED <file>` or `DIFFERENT <file>`; exit non-zero on any
   difference or on a bad signature.

## 6. Threat model

| Actor | Attack | Protection | Residual risk |
| --- | --- | --- | --- |
| Compromised CI runner or GitHub Actions dependency | Inserts code into the binary | Independent rebuilds must match; release job refuses to publish if the second CI rebuild differs; users can rebuild | Both CI builds compromised the same way (same image): third-party rebuilders and users close this |
| Compromised container image or Debian snapshot | Backdoored compiler | Pinned digests; the image can be rebuilt from its Dockerfile; anyone can rebuild with a different but equal toolchain and compare (diverse double-compiling is out of scope) | A backdoor in the pinned Rust toolchain itself ("trusting trust") |
| Stolen release signing key | Signs a malicious `SHA256SUMS.txt` | Rebuilding from source shows the files do not match the source | People who only check the signature |
| Malicious mirror | Serves other files | Signature and hash check | None |
| A6 quantum | Forges the signature | ML-DSA-65 + Ed25519 both required | None known; GitHub's build attestations (Sigstore, ECDSA) are classical and are kept as an extra, not relied on |

## 7. What cannot be reproducible (and what to do)

| Artifact | Why not | Partial check |
| --- | --- | --- |
| macOS `.pkg` / `.app` | Code signature and notarization ticket contain Apple-issued timestamps and certificates; the signing identity is private | Rebuild unsigned on macOS with the same Xcode and SDK, strip the signature from the release binary (`codesign --remove-signature` on a copy) and compare the Mach-O; Mach-O `LC_UUID` and SDK paths must also be fixed **(verify feasibility)** |
| Windows installer and `.exe` | Authenticode signature with timestamp | Compare after removing the signature (`osslsigncode remove-signature`) if the binaries are built with a pinned MSVC toolchain and `/Brepro` **(verify)** |
| Android APK | APK Signature Scheme v2/v3 block; the signing key is private | Rebuild unsigned, then compare with the release APK after copying its signature block in (the F-Droid "reproducible with signature copy" method **(verify tooling)**) |
| iOS (TestFlight / App Store) | Apple re-signs and encrypts (FairPlay) | None for the store copy; only the source and an unsigned simulator build |
| Docker image for the sync server | Base image updates | Pin by digest and rebuild; layer timestamps from `SOURCE_DATE_EPOCH` (BuildKit) |

## 8. Quantum safety

Hashes are SHA-256 (128-bit collision resistance classically; quantum
collision search does not beat that in practice). The release signature is
ML-DSA-65 + Ed25519 with both halves required. GitHub build attestations use
classical ECDSA and are not part of the post-quantum chain.

## 9. Failure and recovery cases

| Case | Behaviour |
| --- | --- |
| Two CI builds differ | Release job fails; `diffoscope` output attached to the job; no release |
| A user's rebuild differs | Script prints the differing files and `diffoscope` summary; the user guide says to report it (with `BUILDINFO.txt` and the Docker version) |
| Pinned image deleted upstream | The project keeps a copy in its own GitHub Container Registry by digest |
| Toolchain bug fixed upstream | Bump `rust-toolchain.toml` and the image together in one PR, with a rebuild check |

## 10. Tests

- CI job `reproducible` on every PR touching `Cargo.lock`, `rust-toolchain.toml`,
  `Dockerfile.release` or packaging scripts: build twice on two runners with
  different build directories, users and times (`faketime`) and compare.
- `diffoscope` on failure.
- Verify script tested against a release made from a test tag in a fork,
  including a tampered `SHA256SUMS.txt` (signature fails) and a tampered file
  (hash differs).

## 11. Implementation plan

> **Built (slice 1):** `contrib/release/build-linux.sh` (fixed paths, time,
> locale, umask, build id), deterministic `.tar.gz` and `.deb`, explicit
> modes, `BUILDINFO.txt`, a second CI build from another folder with its own
> crate cache that must match (`linux-rebuild` in `package.yml`), and
> `contrib/release/verify-reproducible.sh`. `codegen-units = 1` was not
> needed: two builds in different folders gave the same `vault` and
> `vaultd` locally, and it would slow every release build. Not yet: the
> pinned container and `rust-toolchain.toml` (it would also pin the phone
> and fuzz jobs, which need their own targets and nightly).


1. **Pin the toolchain** — `rust-toolchain.toml` (new), workflows read it;
   a new `[profile.release]` in `Cargo.toml` (benchmark the size and speed
   change of `codegen-units = 1` first).
2. **Release container** — `contrib/release/Dockerfile.release` (new),
   `contrib/release/build-linux.sh` (new), `contrib/linux/package.sh`
   (tar and gzip flags, explicit modes), `contrib/arch/build.sh`
   (`SOURCE_DATE_EPOCH`, image digest).
3. **Second build in CI** — `.github/workflows/package.yml` and
   `release.yml`: two builds, compare, publish `BUILDINFO.txt`.
4. **Verify script** — `contrib/release/verify-reproducible.sh` (new),
   after `release-signing` is merged (it needs `vault release verify`).
5. **Docs** — user guide chapter 11 (versions and upgrades): how to verify.

## 12. Open questions

- Should a release be held until a **third party** (for example a volunteer
  rebuilder) has confirmed it, or is two CI builds enough?
- Should the project also try reproducible Windows builds (MSVC with
  `/Brepro`), or accept them as signed only?

Decided (README.md): two independent project builds; no outside rebuilder required.
