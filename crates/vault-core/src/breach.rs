//! The offline breach check (docs/design/vault-health.md 3.2, 5): lookup keys
//! from passwords, and the rule for installing a downloaded filter. Nothing
//! here sends anything anywhere; a password is turned into a local 64-bit key
//! that is looked up in the filter file on this computer.

use sha1::{Digest, Sha1};

use crate::fuse::{Filter, FuseError, Header, ReadAt};
use crate::release::{ReleaseError, ReleasePublicKey, check_file, parse_sums};
use crate::rng::SecureRandom;

/// The filter's name in the release's `SHA256SUMS.txt` and in the data directory.
pub const FILE_NAME: &str = "pwned.svf";

/// A filter older than this is shown with its date and an update hint (seconds).
pub const STALE_AFTER: u64 = 365 * 86_400;

/// Share of never-leaked passwords the filter flags anyway, as shown in the UI.
pub const FALSE_POSITIVE_TEXT: &str = "about 1 in 256";

/// The lookup key of a password: the first 8 bytes of its SHA-1 (what HIBP
/// publishes), little endian. SHA-1 is only a lookup key here, not security.
pub fn key_of(password: &str) -> u64 {
    let d = Sha1::digest(password.as_bytes());
    u64::from_le_bytes(d[..8].try_into().expect("8 bytes"))
}

/// Lookup key of a 40-hex-digit SHA-1 line from the HIBP download (only the
/// first 16 digits are used).
pub fn key_of_sha1_hex(hex: &str) -> Option<u64> {
    let h = hex.get(..16)?;
    let mut b = [0u8; 8];
    for (i, o) in b.iter_mut().enumerate() {
        *o = u8::from_str_radix(h.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(u64::from_le_bytes(b))
}

/// What the app tells about the installed filter.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FilterInfo {
    /// Unix seconds of the HIBP download it was built from.
    pub date: u64,
    /// Keys in the filter.
    pub entries: u64,
    /// File size in bytes.
    pub size: u64,
}

/// Why a filter was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallError {
    /// The file's layout is wrong.
    Format(FuseError),
    /// Signature or checksum failed.
    Release(ReleaseError),
    /// Not newer than the installed filter (design 5, "No downgrade").
    NotNewer,
}

impl core::fmt::Display for InstallError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            InstallError::Format(e) => e.fmt(f),
            InstallError::Release(e) => e.fmt(f),
            InstallError::NotNewer => {
                f.write_str("this breach list is not newer than the installed one")
            }
        }
    }
}

/// Check a filter file against the release: the signature over
/// `SHA256SUMS.txt` (both halves), the file's SHA-256 against its line there,
/// then the header against the file length. `sha256` is the hash of the whole
/// file (streamed by the caller); `file` and `len` give access to its bytes.
pub fn verify<R: ReadAt>(
    key: &ReleasePublicKey,
    sums: &[u8],
    sig: &[u8],
    sha256: &[u8; 32],
    file: R,
    len: u64,
) -> Result<FilterInfo, InstallError> {
    key.verify(sums, sig).map_err(InstallError::Release)?;
    let text = core::str::from_utf8(sums)
        .map_err(|_| InstallError::Release(ReleaseError::BadSumsLine(1)))?;
    let entries = parse_sums(text).map_err(InstallError::Release)?;
    check_file(&entries, FILE_NAME, sha256).map_err(InstallError::Release)?;
    let f = Filter::open(file, len).map_err(InstallError::Format)?;
    Ok(info(f.header(), len))
}

fn info(h: &Header, size: u64) -> FilterInfo {
    FilterInfo {
        date: h.source_date,
        entries: h.entries,
        size,
    }
}

/// The no-downgrade rule: a new filter must have a strictly later source date
/// than the installed one. The same bytes again are a no-op, decided by the
/// caller before it gets here.
pub fn check_newer(installed: Option<&FilterInfo>, new: &FilterInfo) -> Result<(), InstallError> {
    match installed {
        Some(old) if new.date <= old.date => Err(InstallError::NotNewer),
        _ => Ok(()),
    }
}

/// An installed, already verified filter ready for lookups.
pub struct Checker<R: ReadAt> {
    filter: Filter<R>,
    size: u64,
}

impl<R: ReadAt> Checker<R> {
    /// Open a verified filter file.
    pub fn open(src: R, len: u64) -> Result<Checker<R>, FuseError> {
        Ok(Checker {
            filter: Filter::open(src, len)?,
            size: len,
        })
    }

    /// Date, entries and size.
    pub fn info(&self) -> FilterInfo {
        info(self.filter.header(), self.size)
    }

    /// Whether the password is probably in the breach list (about 1 in 256
    /// false positives).
    pub fn likely_breached(
        &self,
        password: &str,
        rng: &mut dyn SecureRandom,
    ) -> Result<bool, FuseError> {
        self.filter.contains(key_of(password), rng)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fuse::build;
    use crate::release::{FileHasher, ReleaseSigner};
    use crate::rng::OsRandom;

    fn sample() -> String {
        use std::sync::atomic::{AtomicU32, Ordering};
        static N: AtomicU32 = AtomicU32::new(0);
        format!(
            "p-{}-{}",
            std::process::id(),
            N.fetch_add(1, Ordering::Relaxed)
        )
    }

    struct Fixture {
        key: ReleasePublicKey,
        sums: Vec<u8>,
        sig: Vec<u8>,
        file: Vec<u8>,
        hash: [u8; 32],
        leaked: String,
    }

    fn sums_for(name: &str, hash: &[u8; 32]) -> Vec<u8> {
        format!("{}  {name}\n", data_encoding::HEXLOWER.encode(hash)).into_bytes()
    }

    fn fixture(date: u64) -> Fixture {
        let signer = ReleaseSigner::generate(&mut OsRandom).unwrap();
        let leaked = sample();
        let mut keys: Vec<u64> = (0..3000).map(|_| key_of(&sample())).collect();
        keys.push(key_of(&leaked));
        let file = build(&keys, date).unwrap();
        let mut h = FileHasher::new();
        h.update(&file);
        let hash = h.finish();
        let sums = sums_for(FILE_NAME, &hash);
        let sig = signer.sign(&sums).unwrap();
        Fixture {
            key: signer.public_key(),
            sums,
            sig,
            file,
            hash,
            leaked,
        }
    }

    #[test]
    fn verified_filter_finds_leaked_password() {
        let f = fixture(1_000);
        let len = f.file.len() as u64;
        let i = verify(&f.key, &f.sums, &f.sig, &f.hash, f.file.clone(), len).unwrap();
        assert_eq!((i.date, i.entries, i.size), (1_000, 3001, len));
        let c = Checker::open(f.file, len).unwrap();
        assert!(c.likely_breached(&f.leaked, &mut OsRandom).unwrap());
        let hits = (0..400)
            .filter(|_| c.likely_breached(&sample(), &mut OsRandom).unwrap())
            .count();
        assert!(hits < 10, "{hits}");
    }

    #[test]
    fn tampering_is_refused() {
        let f = fixture(1_000);
        let len = f.file.len() as u64;
        let go = |sums: &[u8], sig: &[u8], hash: &[u8; 32]| {
            verify(&f.key, sums, sig, hash, f.file.clone(), len)
        };
        let mut bad_sig = f.sig.clone();
        bad_sig[0] ^= 1;
        assert_eq!(
            go(&f.sums, &bad_sig, &f.hash),
            Err(InstallError::Release(ReleaseError::BadSignature))
        );
        // Each half of the hybrid signature must verify.
        let mut bad_ed = f.sig.clone();
        *bad_ed.last_mut().unwrap() ^= 1;
        assert!(go(&f.sums, &bad_ed, &f.hash).is_err());
        let mut other = f.hash;
        other[0] ^= 1;
        assert!(matches!(
            go(&f.sums, &f.sig, &other),
            Err(InstallError::Release(ReleaseError::HashMismatch(_)))
        ));
        // Signed sums that do not list the filter.
        let s2 = ReleaseSigner::generate(&mut OsRandom).unwrap();
        let sums = sums_for("other.bin", &f.hash);
        let sig = s2.sign(&sums).unwrap();
        let r = verify(&s2.public_key(), &sums, &sig, &f.hash, f.file.clone(), len);
        assert!(matches!(
            r,
            Err(InstallError::Release(ReleaseError::NotListed(_)))
        ));
        // Signed by another key.
        let r = verify(
            &s2.public_key(),
            &f.sums,
            &f.sig,
            &f.hash,
            f.file.clone(),
            len,
        );
        assert!(r.is_err());
    }

    #[test]
    fn newer_only() {
        let a = FilterInfo {
            date: 10,
            entries: 1,
            size: 1,
        };
        let b = FilterInfo {
            date: 11,
            ..a.clone()
        };
        assert!(check_newer(None, &a).is_ok());
        assert!(check_newer(Some(&a), &b).is_ok());
        assert_eq!(check_newer(Some(&b), &a), Err(InstallError::NotNewer));
        assert_eq!(check_newer(Some(&a), &a), Err(InstallError::NotNewer));
    }

    #[test]
    fn hex_keys_match_password_keys() {
        let p = sample();
        let hex = data_encoding::HEXUPPER.encode(&Sha1::digest(p.as_bytes()));
        assert_eq!(key_of_sha1_hex(&hex), Some(key_of(&p)));
        assert_eq!(key_of_sha1_hex("zz"), None);
    }
}
