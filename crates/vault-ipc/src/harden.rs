//! Process hardening for every program that holds vault secrets: vaultd,
//! vault-gui, vault-prompt, the `vault` CLI, the browser helper, vault-gpg
//! and vault-sync. Each calls [`harden_client`] (vaultd its own stronger
//! variant) first thing in `main`, before it reads a password or a key.
//!
//! - Linux: no core dumps (`RLIMIT_CORE` 0), and all memory locked out of
//!   swap with `mlockall` when the memory lock limit is unlimited. Only
//!   vaultd also makes itself not dumpable (`PR_SET_DUMPABLE` 0): a client
//!   must stay identifiable by its `/proc/<pid>/exe`. Secrets themselves sit
//!   in locked buffers (`vault_secmem::SecretVec`) whatever the limit.
//! - macOS: no core dumps and, in release builds, no debugger attach
//!   (`PT_DENY_ATTACH`). macOS has no `mlockall`, but always encrypts swap
//!   with a key that never leaves the kernel.
//! - Windows: no crash dumps or Windows Error Reporting, and a process ACL
//!   that stops memory reads by other programs (`harden_process`); vaultd
//!   also locks its heap with `LockedAlloc` (docs/windows.md, "Memory
//!   protection").
//!
//! None of these failures stops a program: each is reported once on
//! standard error and the program goes on.

#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;

#[cfg(unix)]
pub use unix::*;
#[cfg(windows)]
pub use windows::*;

/// Harden this process at start, as every client program does. Warnings go
/// to standard error once, prefixed with `program`; nothing here exits.
pub fn harden_client(program: &str) {
    for w in client_steps() {
        eprintln!("{program}: warning: {w}");
    }
}

/// The steps of [`harden_client`], returning its warnings.
pub fn client_steps() -> Vec<String> {
    #[cfg(unix)]
    {
        #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
        let mut warn = client_dumps();
        #[cfg(target_os = "linux")]
        match lock_all_memory(u64::MAX, true) {
            // A finite limit (8 MiB on most systems) is normal for desktop
            // programs and not worth a warning on every run; with
            // `mlockall(MCL_FUTURE)` an allocation past it would fail, so
            // a client locks only when the limit is unlimited.
            MemLock::Locked | MemLock::LimitTooLow { .. } => {}
            MemLock::Failed(e) => warn.push(e),
        }
        warn
    }
    #[cfg(windows)]
    {
        harden_process()
    }
    #[cfg(not(any(unix, windows)))]
    {
        Vec::new()
    }
}
