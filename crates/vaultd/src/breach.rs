//! The installed breach list (docs/design/vault-health.md 5): `pwned.svf` in
//! the data directory, with the release's `SHA256SUMS.txt` and
//! `SHA256SUMS.txt.sig` beside it. It is read with positioned reads (not
//! mapped, because the daemon runs under `mlockall`); the file is checked
//! against the signed checksums before any lookup, and the page cache is
//! dropped after each run. Downloading it is the client's job; nothing here
//! touches the network.

use std::fs::File;
use std::io::Read;
use std::path::Path;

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
        #[cfg(unix)]
        {
            use nix::fcntl::{PosixFadviseAdvice, posix_fadvise};
            let _ = posix_fadvise(&self.file, 0, 0, PosixFadviseAdvice::POSIX_FADV_DONTNEED);
        }
        #[cfg(not(unix))]
        let _ = &self.file;
    }
}

/// Open and verify the breach list in `dir`. `Ok(None)` means none is
/// installed; `Err` is why a file that is there cannot be trusted.
pub fn open(dir: &Path) -> Result<Option<Installed>, String> {
    open_with(dir, RELEASE_KEY)
}

fn open_with(dir: &Path, key_text: &str) -> Result<Option<Installed>, String> {
    let path = dir.join(FILE_NAME);
    let mut file = match File::open(&path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot open the breach list: {e}")),
    };
    let key = ReleasePublicKey::from_text(key_text).map_err(|e| e.to_string())?;
    let sums = std::fs::read(dir.join(SUMS_NAME))
        .map_err(|_| format!("{SUMS_NAME} is missing next to the breach list"))?;
    let sig = std::fs::read(dir.join(SIG_NAME))
        .map_err(|_| format!("{SIG_NAME} is missing next to the breach list"))?;
    let len = file.metadata().map_err(|e| e.to_string())?.len();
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
    breach::verify(&key, &sums, &sig, &hasher.finish(), at, len).map_err(|e| e.to_string())?;
    let checker = Checker::open(FileAt(file.try_clone().map_err(|e| e.to_string())?), len)
        .map_err(|e| e.to_string())?;
    Ok(Some(Installed { checker, file }))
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
        assert!(open_with(&dir, &key_text).unwrap().is_none());

        let keys: Vec<u64> = (0..500u64)
            .map(|i| breach::key_of(&format!("x{i}-{}", dir.display())))
            .collect();
        let file = build(&keys, 77).unwrap();
        std::fs::write(dir.join(FILE_NAME), &file).unwrap();
        // File but no checksums: refused.
        assert!(open_with(&dir, &key_text).is_err());

        let mut h = FileHasher::new();
        h.update(&file);
        let sums = format!(
            "{}  {FILE_NAME}\n",
            data_encoding::HEXLOWER.encode(&h.finish())
        );
        std::fs::write(dir.join(SUMS_NAME), &sums).unwrap();
        std::fs::write(dir.join(SIG_NAME), signer.sign(sums.as_bytes()).unwrap()).unwrap();
        let inst = open_with(&dir, &key_text).unwrap().unwrap();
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

        // One flipped byte in the filter: refused.
        let mut bad = file.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        std::fs::write(dir.join(FILE_NAME), &bad).unwrap();
        assert!(open_with(&dir, &key_text).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
