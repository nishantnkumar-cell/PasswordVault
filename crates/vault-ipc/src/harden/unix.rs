//! Linux and macOS process hardening (see the parent module).

#![allow(unsafe_code)]

use nix::sys::resource::{Resource, setrlimit};

/// No core dumps (`RLIMIT_CORE` 0). Returns warnings.
pub fn no_core_dumps() -> Vec<String> {
    match setrlimit(Resource::RLIMIT_CORE, 0, 0) {
        Ok(()) => Vec::new(),
        Err(e) => vec![format!("could not turn off core dumps: {e}")],
    }
}

/// vaultd's steps: no core dumps; on Linux not dumpable either (no
/// `ptrace` attach or `/proc/<pid>/mem` reads by other processes of this
/// user); on macOS no debugger attach (release builds). Returns warnings.
pub fn deny_dumps() -> Vec<String> {
    let mut warn = no_core_dumps();
    #[cfg(any(target_os = "linux", target_os = "android"))]
    if let Err(e) = nix::sys::prctl::set_dumpable(false) {
        warn.push(format!("could not clear the dumpable flag: {e}"));
    }
    warn.extend(deny_attach());
    warn
}

/// A client's steps: no core dumps, and on macOS no debugger attach
/// (release builds). Not `PR_SET_DUMPABLE` 0: that makes `/proc/<pid>/exe`
/// unreadable to vaultd, which names the connecting program by it in the
/// pairing and approval windows, the user's best sign of an impostor.
pub fn client_dumps() -> Vec<String> {
    let mut warn = no_core_dumps();
    warn.extend(deny_attach());
    warn
}

/// `PT_DENY_ATTACH`: a debugger attaching later makes the kernel refuse it.
/// Release builds only, so tests and debug builds can still be debugged.
#[cfg(all(target_os = "macos", not(debug_assertions)))]
fn deny_attach() -> Option<String> {
    // SAFETY: PT_DENY_ATTACH takes no address or data and only sets a flag
    // on this process.
    let r = unsafe { nix::libc::ptrace(nix::libc::PT_DENY_ATTACH, 0, std::ptr::null_mut(), 0) };
    (r != 0).then(|| {
        format!(
            "could not deny debugger attach: {}",
            std::io::Error::last_os_error()
        )
    })
}

#[cfg(not(all(target_os = "macos", not(debug_assertions))))]
fn deny_attach() -> Option<String> {
    None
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
        // Only the rlimit, in this process: the dumpable flag and
        // PT_DENY_ATTACH are tested in a child (vaultd's approve tests).
        assert!(no_core_dumps().is_empty());
        let (soft, hard) = nix::sys::resource::getrlimit(Resource::RLIMIT_CORE).unwrap();
        assert_eq!((soft, hard), (0, 0));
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
        }
    }
}
