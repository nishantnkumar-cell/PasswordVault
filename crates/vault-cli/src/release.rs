//! `vault verify-release`, which checks a download against the release's
//! signed checksum file, and the hidden `vault release-key` the owner and the
//! release workflow use to make and use the release signing key
//! (contrib/release/README.md).

use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use vault_core::OsRandom;
use vault_core::release::{
    FileHasher, ReleaseError, ReleasePublicKey, ReleaseSigner, check_file, parse_sums,
};
use zeroize::Zeroizing;

use crate::{die, flag_value};

/// The release public key, built in from the committed file.
const RELEASE_KEY: &str = include_str!("../../../contrib/release/release-signing.pub");

fn embedded_key() -> Result<ReleasePublicKey, ReleaseError> {
    ReleasePublicKey::from_text(RELEASE_KEY)
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|e| format!("cannot read {}: {e}", path.display()))
}

fn sha256_file(path: &Path) -> Result<[u8; 32], String> {
    let mut f = fs::File::open(path).map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    let mut h = FileHasher::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => h.update(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
        }
    }
    Ok(h.finish())
}

const VERIFY_USAGE: &str = "usage: vault verify-release SHA256SUMS.txt SHA256SUMS.txt.sig FILE..\n       \
     vault verify-release SHA256SUMS.txt SHA256SUMS.txt.sig --all";

/// What to check after the signature.
enum Files<'a> {
    /// These files, each by its own path.
    Named(&'a [String]),
    /// Every listed file found next to the checksum file.
    All,
}

/// Check the signature on the checksum file with `key`, then the files.
/// Returns the lines to print, or why verification failed.
fn verify(
    key: &ReleasePublicKey,
    sums_path: &Path,
    sig_path: &Path,
    files: Files,
) -> Result<Vec<String>, String> {
    let sums_bytes = read(sums_path)?;
    let sig = read(sig_path)?;
    let shown = sums_path.display();
    key.verify(&sums_bytes, &sig)
        .map_err(|e| format!("{shown}: {e}"))?;
    let mut out = vec![format!(
        "Good signature on {shown} (ML-DSA-65 and Ed25519)."
    )];
    let text = std::str::from_utf8(&sums_bytes).map_err(|_| format!("{shown} is not text"))?;
    let sums = parse_sums(text).map_err(|e| format!("{shown}: {e}"))?;
    let targets: Vec<(String, PathBuf)> = match files {
        Files::Named([]) => {
            return Err("no files named, so nothing was checked (name them, or use --all)".into());
        }
        Files::Named(files) => files
            .iter()
            .map(|f| {
                let name = Path::new(f)
                    .file_name()
                    .and_then(|n| n.to_str())
                    .ok_or_else(|| format!("{f} is not a file name"))?;
                Ok((name.to_string(), PathBuf::from(f)))
            })
            .collect::<Result<_, String>>()?,
        Files::All => {
            let dir = sums_path.parent().unwrap_or(Path::new(""));
            let found: Vec<_> = sums
                .iter()
                .map(|e| (e.name.clone(), dir.join(&e.name)))
                .filter(|(_, p)| p.is_file())
                .collect();
            if found.is_empty() {
                return Err(format!(
                    "none of the files {shown} lists is in the same folder, so nothing was checked"
                ));
            }
            out.push(format!(
                "Checking the {} of {} listed files found next to {shown}.",
                found.len(),
                sums.len()
            ));
            found
        }
    };
    let mut failures = Vec::new();
    for (name, path) in &targets {
        match sha256_file(path).and_then(|h| check_file(&sums, name, &h).map_err(|e| e.to_string()))
        {
            Ok(()) => out.push(format!("OK    {}", path.display())),
            Err(e) => failures.push(e),
        }
    }
    if failures.is_empty() {
        Ok(out)
    } else {
        failures.push("verification FAILED".into());
        Err(failures.join("\nvault: "))
    }
}

/// `vault verify-release SUMS SIG (FILE.. | --all)`.
pub fn verify_release(args: &[String]) {
    let all = args.iter().any(|a| a == "--all");
    let pos: Vec<String> = args.iter().filter(|a| *a != "--all").cloned().collect();
    let [sums_path, sig_path, files @ ..] = pos.as_slice() else {
        die(VERIFY_USAGE);
    };
    let files = match (all, files.is_empty()) {
        (true, true) => Files::All,
        (false, false) => Files::Named(files),
        (false, true) => die(format!(
            "name the downloads to check, or --all for every listed file in the folder\n{VERIFY_USAGE}"
        )),
        (true, false) => die(format!(
            "give either files or --all, not both\n{VERIFY_USAGE}"
        )),
    };
    let key = embedded_key().unwrap_or_else(|e| die(e));
    match verify(&key, Path::new(sums_path), Path::new(sig_path), files) {
        Ok(lines) => lines.iter().for_each(|l| println!("{l}")),
        Err(e) => die(e),
    }
}

/// `vault release-key new|sign` (hidden; contrib/release/README.md).
pub fn release_key(args: &[String]) {
    match args.first().map(String::as_str) {
        Some("new") => new_key(&args[1..]),
        Some("sign") => sign(&args[1..]),
        _ => die("usage: vault release-key new --out SEED_FILE\n       \
             vault release-key sign FILE --seed-file SEED_FILE [--out FILE.sig]"),
    }
}

/// Make a new key: the seed goes to a new file only the owner can read, the
/// public key to stdout.
fn new_key(args: &[String]) {
    let out = flag_value(args, "--out")
        .unwrap_or_else(|| die("say where to write the secret seed: --out SEED_FILE"));
    let signer = ReleaseSigner::generate(&mut OsRandom).unwrap_or_else(|e| die(e));
    let mut opts = fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut opts, 0o600);
    let mut f = opts
        .open(&out)
        .unwrap_or_else(|e| die(format!("cannot create {out} (it must not exist yet): {e}")));
    let seed = signer.seed_hex();
    f.write_all(seed.as_bytes())
        .and_then(|()| f.write_all(b"\n"))
        .and_then(|()| f.sync_all())
        .unwrap_or_else(|e| die(format!("cannot write {out}: {e}")));
    let pk = signer.public_key();
    eprintln!(
        "Wrote the secret seed to {out}. Put it in the RELEASE_SIGNING_SEED secret of the `release` environment, keep an \
         offline copy, then delete it here.\nPublic key fingerprint (SHA-256): {}\n\
         Commit the text below as contrib/release/release-signing.pub:",
        pk.fingerprint()
    );
    print!("{}", pk.to_text());
}

/// Sign FILE with the seed in SEED_FILE (a file, never the command line, so
/// it stays out of logs and process lists). Refuses a seed whose public key is
/// not the one built in, so a release cannot be signed with a key users
/// cannot check.
fn sign(args: &[String]) {
    let file = args
        .first()
        .filter(|a| !a.starts_with("--"))
        .cloned()
        .unwrap_or_else(|| die("say which file to sign"));
    let out = flag_value(args, "--out").unwrap_or_else(|| format!("{file}.sig"));
    let seed_file = flag_value(args, "--seed-file")
        .unwrap_or_else(|| die("say where the seed is: --seed-file SEED_FILE"));
    let seed = Zeroizing::new(
        fs::read(&seed_file).unwrap_or_else(|e| die(format!("cannot read {seed_file}: {e}"))),
    );
    let seed = std::str::from_utf8(&seed).unwrap_or_else(|_| die(ReleaseError::BadSeed));
    let signer = ReleaseSigner::from_seed_hex(seed).unwrap_or_else(|e| die(e));
    let pk = signer.public_key();
    match embedded_key() {
        Ok(k) if k == pk => {}
        Ok(_) => die(format!(
            "that seed is not the key in contrib/release/release-signing.pub \
             (its fingerprint is {})",
            pk.fingerprint()
        )),
        Err(e) => die(e),
    }
    let msg = read(Path::new(&file)).unwrap_or_else(|e| die(e));
    let sig = signer.sign(&msg).unwrap_or_else(|e| die(e));
    pk.verify(&msg, &sig)
        .unwrap_or_else(|e| die(format!("the new signature does not verify: {e}")));
    fs::write(&out, &sig).unwrap_or_else(|e| die(format!("cannot write {out}: {e}")));
    println!(
        "Signed {file} -> {out} (key fingerprint {})",
        pk.fingerprint()
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A throwaway folder with a signed checksum file over `files`.
    struct Fixture {
        dir: PathBuf,
        key: ReleasePublicKey,
    }

    impl Fixture {
        fn new(tag: &str, files: &[(&str, &[u8])], extra_sums: &str) -> Fixture {
            let dir = std::env::temp_dir()
                .join(format!("vault-verify-release-{tag}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&dir);
            fs::create_dir_all(&dir).unwrap();
            let mut sums = String::new();
            for (name, body) in files {
                fs::write(dir.join(name), body).unwrap();
                let mut h = FileHasher::new();
                h.update(body);
                let hex: String = h.finish().iter().map(|b| format!("{b:02x}")).collect();
                sums.push_str(&format!("{hex}  {name}\n"));
            }
            sums.push_str(extra_sums);
            // A throwaway key for tests only.
            let signer = ReleaseSigner::from_seed(Zeroizing::new([42; 32]));
            fs::write(dir.join("SHA256SUMS.txt"), &sums).unwrap();
            fs::write(
                dir.join("SHA256SUMS.txt.sig"),
                signer.sign(sums.as_bytes()).unwrap(),
            )
            .unwrap();
            Fixture {
                dir,
                key: signer.public_key(),
            }
        }

        fn path(&self, name: &str) -> String {
            self.dir.join(name).to_string_lossy().into_owned()
        }

        fn run(&self, files: Files) -> Result<Vec<String>, String> {
            verify(
                &self.key,
                &self.dir.join("SHA256SUMS.txt"),
                &self.dir.join("SHA256SUMS.txt.sig"),
                files,
            )
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    const FILES: &[(&str, &[u8])] = &[("a.deb", b"package a"), ("b.exe", b"installer b")];

    #[test]
    fn good() {
        let f = Fixture::new("good", FILES, "");
        let named = [f.path("a.deb"), f.path("b.exe")];
        let out = f.run(Files::Named(&named)).unwrap();
        assert!(out[0].starts_with("Good signature"));
        assert_eq!(out.iter().filter(|l| l.starts_with("OK")).count(), 2);
        let out = f.run(Files::All).unwrap();
        assert_eq!(out.iter().filter(|l| l.starts_with("OK")).count(), 2);
    }

    #[test]
    fn tampered_file() {
        let f = Fixture::new("tampered", FILES, "");
        fs::write(f.dir.join("b.exe"), b"installer B").unwrap();
        let named = [f.path("a.deb"), f.path("b.exe")];
        let e = f.run(Files::Named(&named)).unwrap_err();
        assert!(e.contains("b.exe DOES NOT MATCH"), "{e}");
        assert!(e.contains("FAILED"));
        assert!(
            f.run(Files::All)
                .unwrap_err()
                .contains("b.exe DOES NOT MATCH")
        );
        // A changed checksum file fails the signature.
        let sums = f.dir.join("SHA256SUMS.txt");
        let mut text = fs::read(&sums).unwrap();
        text[0] ^= 1;
        fs::write(&sums, text).unwrap();
        assert!(f.run(Files::All).unwrap_err().contains("BAD SIGNATURE"));
    }

    #[test]
    fn missing_file() {
        let f = Fixture::new("missing", FILES, "");
        fs::remove_file(f.dir.join("b.exe")).unwrap();
        // Named but missing: fails.
        let named = [f.path("a.deb"), f.path("b.exe")];
        let e = f.run(Files::Named(&named)).unwrap_err();
        assert!(e.contains("cannot read"), "{e}");
        // Not listed: fails.
        fs::write(f.dir.join("c.zip"), b"other").unwrap();
        let named = [f.path("c.zip")];
        assert!(
            f.run(Files::Named(&named))
                .unwrap_err()
                .contains("not listed")
        );
        // --all checks the files that are there.
        let out = f.run(Files::All).unwrap();
        assert_eq!(out.iter().filter(|l| l.starts_with("OK")).count(), 1);
    }

    #[test]
    fn no_files() {
        let f = Fixture::new("none", FILES, "");
        for (name, _) in FILES {
            fs::remove_file(f.dir.join(name)).unwrap();
        }
        let e = f.run(Files::All).unwrap_err();
        assert!(e.contains("nothing was checked"), "{e}");
        let e = f.run(Files::Named(&[])).unwrap_err();
        assert!(e.contains("nothing was checked"), "{e}");
    }

    #[test]
    fn duplicate_entry() {
        let dup = format!("{}  a.deb\n", "00".repeat(32));
        let f = Fixture::new("dup", FILES, &dup);
        let named = [f.path("a.deb")];
        let e = f.run(Files::Named(&named)).unwrap_err();
        assert!(e.contains("more than once"), "{e}");
    }
}
