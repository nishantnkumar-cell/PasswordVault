//! The installed breach list (docs/design/vault-health.md 5): `pwned.svf` in
//! the data directory, with the release's `SHA256SUMS.txt` and
//! `SHA256SUMS.txt.sig` beside it. It is read with positioned reads (not
//! mapped, because the daemon runs under `mlockall`); the file is checked
//! against the signed checksums before any lookup, and the page cache is
//! dropped after each run. Downloading it is the client's job; nothing here
//! touches the network.

use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use vault_core::breach::{self, Checker, FILE_NAME};
use vault_core::fuse::{FuseError, ReadAt};
use vault_core::release::{FileHasher, ReleasePublicKey};
use vault_ipc::BreachState;

/// The release public key, built in from the committed file.
const RELEASE_KEY: &str = include_str!("../../../contrib/release/release-signing.pub");

/// Names of the checksum file and its signature in the data directory.
pub const SUMS_NAME: &str = "SHA256SUMS.txt";
/// The signature file name.
pub const SIG_NAME: &str = "SHA256SUMS.txt.sig";

/// An open file read at offsets.
pub struct FileAt(File);

impl ReadAt for FileAt {
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> Result<(), FuseError> {
        #[cfg(unix)]
        let r = std::os::unix::fs::FileExt::read_exact_at(&self.0, buf, offset);
        #[cfg(windows)]
        let r = {
            let mut done = 0;
            let mut res = Ok(());
            while done < buf.len() {
                match std::os::windows::fs::FileExt::seek_read(
                    &self.0,
                    &mut buf[done..],
                    offset + done as u64,
                ) {
                    Ok(0) => {
                        res = Err(std::io::ErrorKind::UnexpectedEof.into());
                        break;
                    }
                    Ok(n) => done += n,
                    Err(e) => {
                        res = Err(e);
                        break;
                    }
                }
            }
            res
        };
        r.map_err(|_| FuseError::Read)
    }
}

/// A verified, open breach list.
pub struct Installed {
    /// Lookups.
    pub checker: Checker<FileAt>,
    file: File,
}

impl Installed {
    /// State to put in a report.
    pub fn state(&self) -> BreachState {
        let i = self.checker.info();
        BreachState::Installed {
            date: i.date,
            entries: i.entries,
            size: i.size,
        }
    }

    /// Ask the system to drop the file's cached pages, so a run leaves
    /// nothing to probe later.
    pub fn drop_cache(&self) {
        #[cfg(target_os = "linux")]
        {
            use nix::fcntl::{PosixFadviseAdvice, posix_fadvise};
            let _ = posix_fadvise(&self.file, 0, 0, PosixFadviseAdvice::POSIX_FADV_DONTNEED);
        }
        #[cfg(not(target_os = "linux"))]
        let _ = &self.file;
    }
}

/// What identifies a file's contents without reading them: size, times
/// (ctime cannot be set from user space, so an edit in place shows even if
/// the modification time is put back) and, on Unix, device and inode.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Ident {
    len: u64,
    mtime: (i64, i64),
    ctime: (i64, i64),
    node: (u64, u64),
}

fn ident(m: &std::fs::Metadata) -> Ident {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        Ident {
            len: m.len(),
            mtime: (m.mtime(), m.mtime_nsec()),
            ctime: (m.ctime(), m.ctime_nsec()),
            node: (m.dev(), m.ino()),
        }
    }
    #[cfg(not(unix))]
    {
        let t = m
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or((0, 0), |d| {
                (d.as_secs() as i64, i64::from(d.subsec_nanos()))
            });
        Ident {
            len: m.len(),
            mtime: t,
            ctime: t,
            node: (0, 0),
        }
    }
}

/// A file younger than this when it was checked is not trusted from the
/// cache (the "racily clean" rule: a write in the same clock tick as the
/// check could leave the identity unchanged), so it is checked again.
const RACY: Duration = Duration::from_secs(2);

type Verdict = Result<Arc<Installed>, String>;

struct Cached {
    dir: PathBuf,
    key: String,
    ident: Ident,
    sums: Vec<u8>,
    sig: Vec<u8>,
    verdict: Verdict,
}

static CACHE: Mutex<Option<Cached>> = Mutex::new(None);

/// How many times a whole filter file was hashed and verified (tests).
#[cfg(test)]
static VERIFICATIONS: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// Open and verify the breach list in `dir`. `Ok(None)` means none is
/// installed; `Err` is why a file that is there cannot be trusted.
///
/// Hashing 1.1 GB takes about a second, so the verdict is kept and reused
/// while the file is the same file: same size, times, device and inode, the
/// open handle that was hashed still has that identity, and the checksum and
/// signature files are byte for byte the same. Anything else, and any file
/// changed within [`RACY`] of its check, is verified again in full.
pub fn open(dir: &Path) -> Result<Option<Arc<Installed>>, String> {
    open_with(dir, RELEASE_KEY, RACY)
}

fn open_with(dir: &Path, key_text: &str, racy: Duration) -> Result<Option<Arc<Installed>>, String> {
    let path = dir.join(FILE_NAME);
    let mut file = match File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot open the breach list: {e}")),
    };
    let meta = file.metadata().map_err(|e| e.to_string())?;
    let id = ident(&meta);
    let sums = std::fs::read(dir.join(SUMS_NAME))
        .map_err(|_| format!("{SUMS_NAME} is missing next to the breach list"))?;
    let sig = std::fs::read(dir.join(SIG_NAME))
        .map_err(|_| format!("{SIG_NAME} is missing next to the breach list"))?;
    let mut cache = CACHE.lock().unwrap_or_else(|p| p.into_inner());
    if let Some(c) = cache.as_ref() {
        let same_file = c.dir == dir && c.key == key_text && c.ident == id;
        let same_sums = c.sums == sums && c.sig == sig;
        // The handle that was hashed must still be the file it was.
        let handle_ok = match &c.verdict {
            Ok(i) => i.file.metadata().is_ok_and(|m| ident(&m) == id),
            Err(_) => true,
        };
        if same_file && same_sums && handle_ok {
            return c.verdict.clone().map(Some);
        }
    }
    let verdict = verify_file(&mut file, &meta, key_text, &sums, &sig);
    let age = |t: Option<std::time::SystemTime>| {
        t.and_then(|t| t.elapsed().ok()).unwrap_or(Duration::ZERO)
    };
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    let young = !racy.is_zero()
        && (age(meta.modified().ok()) < racy || now - id.ctime.0 < racy.as_secs() as i64);
    *cache = if young {
        None
    } else {
        Some(Cached {
            dir: dir.to_path_buf(),
            key: key_text.to_owned(),
            ident: id,
            sums,
            sig,
            verdict: verdict.clone(),
        })
    };
    verdict.map(Some)
}

/// The full check: signature, checksum line, whole-file SHA-256, header.
fn verify_file(
    file: &mut File,
    meta: &std::fs::Metadata,
    key_text: &str,
    sums: &[u8],
    sig: &[u8],
) -> Verdict {
    #[cfg(test)]
    VERIFICATIONS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let key = ReleasePublicKey::from_text(key_text).map_err(|e| e.to_string())?;
    let len = meta.len();
    let mut hasher = FileHasher::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        match file.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => hasher.update(&buf[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(format!("cannot read the breach list: {e}")),
        }
    }
    let at = FileAt(file.try_clone().map_err(|e| e.to_string())?);
    breach::verify(&key, sums, sig, &hasher.finish(), at, len).map_err(|e| e.to_string())?;
    let checker = Checker::open(FileAt(file.try_clone().map_err(|e| e.to_string())?), len)
        .map_err(|e| e.to_string())?;
    Ok(Arc::new(Installed {
        checker,
        file: file.try_clone().map_err(|e| e.to_string())?,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_core::OsRandom;
    use vault_core::fuse::build;
    use vault_core::release::ReleaseSigner;

    fn tmp() -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "vaultd-breach-{}-{:x}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_nanos())
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn missing_unsigned_and_good() {
        let dir = tmp();
        let signer = ReleaseSigner::generate(&mut OsRandom).unwrap();
        let key_text = signer.public_key().to_text();
        assert!(open_with(&dir, &key_text, RACY).unwrap().is_none());

        let keys: Vec<u64> = (0..500u64)
            .map(|i| breach::key_of(&format!("x{i}-{}", dir.display())))
            .collect();
        let file = build(&keys, 77).unwrap();
        std::fs::write(dir.join(FILE_NAME), &file).unwrap();
        // File but no checksums: refused.
        assert!(open_with(&dir, &key_text, RACY).is_err());

        let mut h = FileHasher::new();
        h.update(&file);
        let sums = format!(
            "{}  {FILE_NAME}\n",
            data_encoding::HEXLOWER.encode(&h.finish())
        );
        std::fs::write(dir.join(SUMS_NAME), &sums).unwrap();
        std::fs::write(dir.join(SIG_NAME), signer.sign(sums.as_bytes()).unwrap()).unwrap();
        let inst = open_with(&dir, &key_text, RACY).unwrap().unwrap();
        assert_eq!(
            inst.state(),
            BreachState::Installed {
                date: 77,
                entries: 500,
                size: file.len() as u64
            }
        );
        let p = format!("x3-{}", dir.display());
        assert!(inst.checker.likely_breached(&p, &mut OsRandom).unwrap());
        inst.drop_cache();

        // A file that has rested is verified once, then served from the
        // cache; a changed file or changed checksums are verified again.
        use std::sync::atomic::Ordering::Relaxed;
        let n0 = VERIFICATIONS.load(Relaxed);
        std::thread::sleep(Duration::from_millis(30));
        let a = open_with(&dir, &key_text, Duration::ZERO).unwrap().unwrap();
        let b = open_with(&dir, &key_text, Duration::ZERO).unwrap().unwrap();
        assert!(Arc::ptr_eq(&a, &b));
        assert_eq!(VERIFICATIONS.load(Relaxed), n0 + 1);
        std::fs::write(dir.join(SIG_NAME), [0u8; 4]).unwrap();
        assert!(open_with(&dir, &key_text, Duration::ZERO).is_err());
        assert_eq!(VERIFICATIONS.load(Relaxed), n0 + 2);
        std::fs::write(dir.join(SIG_NAME), signer.sign(sums.as_bytes()).unwrap()).unwrap();
        assert!(
            open_with(&dir, &key_text, Duration::ZERO)
                .unwrap()
                .is_some()
        );

        // One flipped byte in the filter: refused.
        let mut bad = file.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        std::thread::sleep(Duration::from_millis(30));
        std::fs::write(dir.join(FILE_NAME), &bad).unwrap();
        assert!(open_with(&dir, &key_text, Duration::ZERO).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
