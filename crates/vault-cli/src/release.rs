//! `vault verify-release`, which checks a download against the release's
//! signed checksum file, and the hidden `vault release-key` the owner and the
//! release workflow use to make and use the release signing key
//! (contrib/release/README.md).

use std::fs;
use std::io::{Read, Write};
use std::path::Path;

use vault_core::OsRandom;
use vault_core::release::{
    FileHasher, ReleaseError, ReleasePublicKey, ReleaseSigner, check_file, parse_sums,
};

use crate::{die, flag_value};

/// The release public key, built in from the committed file.
const RELEASE_KEY: &str = include_str!("../../../contrib/release/release-signing.pub");

/// The environment variable that holds the signing seed for `release-key sign`.
const SEED_ENV: &str = "RELEASE_SIGNING_SEED";

fn embedded_key() -> Result<ReleasePublicKey, ReleaseError> {
    ReleasePublicKey::from_text(RELEASE_KEY)
}

fn read(path: &str) -> Vec<u8> {
    fs::read(path).unwrap_or_else(|e| die(format!("cannot read {path}: {e}")))
}

fn sha256_file(path: &str) -> [u8; 32] {
    let mut f = fs::File::open(path).unwrap_or_else(|e| die(format!("cannot read {path}: {e}")));
    let mut h = FileHasher::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => h.update(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => die(format!("cannot read {path}: {e}")),
        }
    }
    h.finish()
}

/// `vault verify-release SUMS SIG [FILE..]`.
pub fn verify_release(args: &[String]) {
    let [sums_path, sig_path, files @ ..] = args else {
        die("usage: vault verify-release SHA256SUMS.txt SHA256SUMS.txt.sig [FILE..]");
    };
    let key = embedded_key().unwrap_or_else(|e| die(e));
    let sums_bytes = read(sums_path);
    let sig = read(sig_path);
    key.verify(&sums_bytes, &sig)
        .unwrap_or_else(|e| die(format!("{sums_path}: {e}")));
    println!("Good signature on {sums_path} (ML-DSA-65 and Ed25519).");
    let text = std::str::from_utf8(&sums_bytes)
        .unwrap_or_else(|_| die(format!("{sums_path} is not text")));
    let sums = parse_sums(text).unwrap_or_else(|e| die(format!("{sums_path}: {e}")));
    if files.is_empty() {
        println!(
            "No files named, so none were checked. Name the downloads to check, e.g.\n  \
             vault verify-release {sums_path} {sig_path} secret-vault_*_amd64.deb"
        );
        return;
    }
    let mut failed = false;
    for f in files {
        let name = Path::new(f)
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_else(|| die(format!("{f} is not a file name")));
        match check_file(&sums, name, &sha256_file(f)) {
            Ok(()) => println!("OK    {f}"),
            Err(e) => {
                eprintln!("vault: {e}");
                failed = true;
            }
        }
    }
    if failed {
        die("verification FAILED");
    }
}

/// `vault release-key new|sign` (hidden; contrib/release/README.md).
pub fn release_key(args: &[String]) {
    match args.first().map(String::as_str) {
        Some("new") => new_key(&args[1..]),
        Some("sign") => sign(&args[1..]),
        _ => die("usage: vault release-key new --out SEED_FILE\n       \
             RELEASE_SIGNING_SEED=... vault release-key sign FILE --out FILE.sig"),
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
        "Wrote the secret seed to {out}. Put it in the RELEASE_SIGNING_SEED secret, keep an \
         offline copy, then delete it here.\nPublic key fingerprint (SHA-256): {}\n\
         Commit the text below as contrib/release/release-signing.pub:",
        pk.fingerprint()
    );
    print!("{}", pk.to_text());
}

/// Sign FILE with the seed in RELEASE_SIGNING_SEED (never on the command
/// line, so it stays out of logs). Refuses a seed whose public key is not the
/// one built in, so a release cannot be signed with a key users cannot check.
fn sign(args: &[String]) {
    let file = args
        .first()
        .filter(|a| !a.starts_with("--"))
        .cloned()
        .unwrap_or_else(|| die("say which file to sign"));
    let out = flag_value(args, "--out").unwrap_or_else(|| format!("{file}.sig"));
    let seed = zeroize::Zeroizing::new(
        std::env::var(SEED_ENV).unwrap_or_else(|_| die(format!("{SEED_ENV} is not set"))),
    );
    let signer = ReleaseSigner::from_seed_hex(&seed).unwrap_or_else(|e| die(e));
    let pk = signer.public_key();
    match embedded_key() {
        Ok(k) if k == pk => {}
        Ok(_) => die(format!(
            "{SEED_ENV} is not the key in contrib/release/release-signing.pub \
             (its fingerprint is {})",
            pk.fingerprint()
        )),
        Err(e) => die(e),
    }
    let msg = read(&file);
    let sig = signer.sign(&msg).unwrap_or_else(|e| die(e));
    pk.verify(&msg, &sig)
        .unwrap_or_else(|e| die(format!("the new signature does not verify: {e}")));
    fs::write(&out, &sig).unwrap_or_else(|e| die(format!("cannot write {out}: {e}")));
    println!(
        "Signed {file} -> {out} (key fingerprint {})",
        pk.fingerprint()
    );
}
