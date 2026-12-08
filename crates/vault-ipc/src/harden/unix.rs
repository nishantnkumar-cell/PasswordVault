//! Linux and macOS process hardening (see the parent module).

#![allow(unsafe_code)]

use nix::sys::resource::{Resource, setrlimit};

/// No core dumps on any Unix; on Linux the process is also not dumpable
/// (no `ptrace` attach or `/proc/<pid>/mem` reads by other processes of
/// this user), and on macOS a debugger may not attach. Returns warnings.
pub fn deny_dumps() -> Vec<String> {
    let mut warn = Vec::new();
    if let Err(e) = setrlimit(Resource::RLIMIT_CORE, 0, 0) {
        warn.push(format!("could not turn off core dumps: {e}"));
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Err(e) = nix::sys::prctl::set_dumpable(false) {
        warn.push(format!("could not clear the dumpable flag: {e}"));
    }
    #[cfg(target_os = "macos")]
    if let Err(e) = deny_attach() {
        warn.push(format!("could not deny debugger attach: {e}"));
    }
    warn
}

/// `PT_DENY_ATTACH`: a debugger attaching later makes the kernel refuse it.
#[cfg(target_os = "macos")]
fn deny_attach() -> std::io::Result<()> {
    // SAFETY: PT_DENY_ATTACH takes no address or data and only sets a flag
    // on this process.
    let r = unsafe { nix::libc::ptrace(nix::libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) };
    if r != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// The outcome of [`lock_all_memory`].
#[cfg(target_os = "linux")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MemLock {
    /// All current and future memory is locked.
    Locked,
    /// The memory lock limit (`soft`, bytes) is below what was asked for,
    /// so nothing was locked.
    LimitTooLow { soft: u64 },
    /// Locking was tried and failed; the message says why.
    Failed(String),
}

/// Lock all memory, current and future, out of swap with `mlockall`, but
/// only when `RLIMIT_MEMLOCK` is unlimited or at least `needed` bytes
/// (`u64::MAX`: only when unlimited). Past the limit an allocation would
/// fail, so below it nothing is locked. The soft limit is raised to the
/// hard one first. `on_fault` locks pages only once they are touched
/// (`MCL_ONFAULT`), so mapped but unused memory (GPU buffers, reserved
/// malloc arenas) takes no RAM. Call it first thing in `main`, before
/// other threads start.
#[cfg(target_os = "linux")]
pub fn lock_all_memory(needed: u64, on_fault: bool) -> MemLock {
    use nix::sys::resource::{RLIM_INFINITY, getrlimit};
    let (soft, hard) = match getrlimit(Resource::RLIMIT_MEMLOCK) {
        Ok(l) => l,
        Err(e) => return MemLock::Failed(format!("could not read RLIMIT_MEMLOCK: {e}")),
    };
    let soft = if soft != hard && setrlimit(Resource::RLIMIT_MEMLOCK, hard, hard).is_ok() {
        hard
    } else {
        soft
    };
    if soft != RLIM_INFINITY && soft < needed {
        return MemLock::LimitTooLow { soft };
    }
    few_malloc_arenas();
    let mut flags = nix::libc::MCL_CURRENT | nix::libc::MCL_FUTURE;
    if on_fault {
        flags |= nix::libc::MCL_ONFAULT;
    }
    // SAFETY: mlockall only changes how this process's pages are paged; it
    // takes no pointers.
    if unsafe { nix::libc::mlockall(flags) } != 0 {
        return MemLock::Failed(format!(
            "could not lock memory, secrets may reach swap: {}",
            std::io::Error::last_os_error()
        ));
    }
    MemLock::Locked
}

/// glibc gives each new thread its own 64 MiB malloc arena, and with
/// `mlockall(MCL_FUTURE)` every reserved arena counts against the lock
/// limit: one per thread soon eats it. Two arenas are plenty. Must run
/// before any thread starts.
#[cfg(all(target_os = "linux", target_env = "gnu"))]
fn few_malloc_arenas() {
    // SAFETY: mallopt only changes an allocator setting; called while the
    // process is still single-threaded.
    if unsafe { nix::libc::mallopt(nix::libc::M_ARENA_MAX, 2) } == 0 {
        eprintln!("warning: could not limit malloc arenas");
    }
}

#[cfg(all(target_os = "linux", not(target_env = "gnu")))]
fn few_malloc_arenas() {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_core_dumps_after_hardening() {
        let warn = deny_dumps();
        assert!(warn.is_empty(), "{warn:?}");
        let (soft, hard) = nix::sys::resource::getrlimit(Resource::RLIMIT_CORE).unwrap();
        assert_eq!((soft, hard), (0, 0));
        #[cfg(target_os = "linux")]
        {
            assert!(!nix::sys::prctl::get_dumpable().unwrap());
            // Our own /proc entries stay readable (vault-gpg opens /dev/fd/N,
            // vaultd reads /proc/self/fdinfo).
            let status = std::fs::read_to_string("/proc/self/status").unwrap();
            assert!(status.contains("VmLck:"));
            assert!(std::fs::read_dir("/proc/self/fd").is_ok());
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn memory_lock_respects_the_limit() {
        use nix::sys::resource::{RLIM_INFINITY, getrlimit};
        let (_, hard) = getrlimit(Resource::RLIMIT_MEMLOCK).unwrap();
        // Asking for more than a finite limit locks nothing and says so.
        if hard != RLIM_INFINITY {
            assert!(matches!(
                lock_all_memory(u64::MAX, true),
                MemLock::LimitTooLow { .. }
            ));
            let status = std::fs::read_to_string("/proc/self/status").unwrap();
            let locked = status
                .lines()
                .find_map(|l| l.strip_prefix("VmLck:"))
                .unwrap()
                .trim()
                .to_owned();
            assert_eq!(locked, "0 kB");
        }
    }
}
