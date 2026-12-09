//! Buffers for secrets that stay out of swap and core dumps, and are wiped
//! when dropped: [`SecretVec`].
//!
//! Each buffer has whole memory pages of its own, so locking and unlocking
//! one never touches another's:
//!
//! - Linux: anonymous pages locked with `mlock`, left out of core dumps
//!   (`MADV_DONTDUMP`) and zeroed in a forked child (`MADV_WIPEONFORK`).
//!   [`SecretVec::hidden`] first tries `memfd_secret` (Linux 5.14 and later,
//!   on by default since 6.5), whose pages are locked and removed from the
//!   kernel's own map; that shared mapping is not inherited by a forked
//!   child at all (`MADV_DONTFORK`). The kernel cannot read these pages, so
//!   a hidden buffer must never be handed to a system call (`write`,
//!   `read`): use it for keys only. While any such page exists the kernel
//!   will not hibernate. Where the call is missing (`ENOSYS`), refused by a
//!   seccomp filter (`EPERM`, as `SystemCallErrorNumber=EPERM` in the
//!   systemd units makes it) or without 1 MiB of lock limit to spare (a
//!   secret page past the limit is a SIGBUS on first touch, not an error),
//!   the buffer falls back to locked anonymous pages. A filter that kills on unknown calls would
//!   kill the process instead: the units list `memfd_secret`.
//! - macOS and other Unix systems: `mlock`.
//! - Windows: `VirtualAlloc` and `VirtualLock`.
//!
//! The memory lock limit (`RLIMIT_MEMLOCK`, 8 MiB on most Linux systems) or
//! the Windows working set may be too small. Then the buffer works the same
//! but is not locked; with `VAULT_LOG=debug` that is said once on standard
//! error. Nothing here ever fails or exits for want of a lock.

use std::fmt;
use std::io;
use std::ops::{Deref, DerefMut};
use std::ptr::NonNull;
use std::sync::atomic::{AtomicBool, Ordering};

use zeroize::Zeroize;

/// A growable byte buffer in pages of its own, locked in RAM where the
/// system allows, and wiped (whole capacity) when dropped or regrown.
pub struct SecretVec {
    mem: Mem,
    len: usize,
}

enum Mem {
    /// Pages of our own: `size` bytes at `ptr`.
    Pages {
        ptr: NonNull<u8>,
        size: usize,
        locked: bool,
        hidden: bool,
    },
    /// Ordinary heap memory, when no pages could be had (or none needed).
    Heap(Box<[u8]>),
}

// SAFETY: a SecretVec owns its memory exclusively, like a Vec<u8>; the raw
// pointer is never shared.
unsafe impl Send for SecretVec {}
// SAFETY: shared references only read, as for Vec<u8>.
unsafe impl Sync for SecretVec {}

impl SecretVec {
    /// An empty buffer that allocates nothing.
    pub fn new() -> SecretVec {
        SecretVec {
            mem: Mem::Heap(Box::new([])),
            len: 0,
        }
    }

    /// An empty buffer with room for `cap` bytes, locked where possible.
    pub fn with_capacity(cap: usize) -> SecretVec {
        SecretVec {
            mem: Mem::new(cap, false),
            len: 0,
        }
    }

    /// An empty buffer with room for `cap` bytes that even the kernel cannot
    /// read (`memfd_secret` on Linux), else as [`Self::with_capacity`]. For
    /// keys: never pass its bytes to a system call.
    pub fn hidden(cap: usize) -> SecretVec {
        SecretVec {
            mem: Mem::new(cap, true),
            len: 0,
        }
    }

    /// `len` zero bytes, locked where possible.
    pub fn zeroed(len: usize) -> SecretVec {
        let mut v = SecretVec::with_capacity(len);
        v.len = len; // Fresh pages and heap are both zeroed.
        v
    }

    /// A locked copy of `bytes`.
    pub fn from_slice(bytes: &[u8]) -> SecretVec {
        let mut v = SecretVec::with_capacity(bytes.len());
        v.extend_from_slice(bytes);
        v
    }

    /// Bytes in use.
    pub fn len(&self) -> usize {
        self.len
    }

    /// Whether no bytes are in use.
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Bytes that fit without regrowing.
    pub fn capacity(&self) -> usize {
        self.mem.all().len()
    }

    /// Whether the memory is locked in RAM.
    pub fn is_locked(&self) -> bool {
        matches!(self.mem, Mem::Pages { locked: true, .. })
    }

    /// Where the bytes are and how many there are room for (tests only).
    #[cfg(test)]
    fn raw(&self) -> (*const u8, usize) {
        let all = self.mem.all();
        (all.as_ptr(), all.len())
    }

    /// Whether the kernel cannot read this memory (`memfd_secret`).
    pub fn is_hidden(&self) -> bool {
        matches!(self.mem, Mem::Pages { hidden: true, .. })
    }

    /// The bytes in use.
    pub fn as_slice(&self) -> &[u8] {
        &self.mem.all()[..self.len]
    }

    /// The bytes in use, writable.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        let len = self.len;
        &mut self.mem.all_mut()[..len]
    }

    /// Make room for `more` bytes. A regrown buffer is a new locked one;
    /// the old one is wiped before it is freed, so no copy is left behind.
    pub fn reserve(&mut self, more: usize) {
        let need = self.len.checked_add(more).expect("capacity overflow");
        if need <= self.capacity() {
            return;
        }
        let cap = need.max(self.capacity().saturating_mul(2)).max(64);
        let hidden = self.is_hidden();
        let mut new = SecretVec {
            mem: Mem::new(cap, hidden),
            len: 0,
        };
        new.mem.all_mut()[..self.len].copy_from_slice(self.as_slice());
        new.len = self.len;
        *self = new; // Drops (wipes) the old buffer.
    }

    /// Append `bytes`, regrowing if needed.
    pub fn extend_from_slice(&mut self, bytes: &[u8]) {
        self.reserve(bytes.len());
        let len = self.len;
        self.mem.all_mut()[len..len + bytes.len()].copy_from_slice(bytes);
        self.len += bytes.len();
    }

    /// Append one byte.
    pub fn push(&mut self, b: u8) {
        self.extend_from_slice(&[b]);
    }

    /// Keep the first `len` bytes and wipe the rest.
    pub fn truncate(&mut self, len: usize) {
        if len < self.len {
            let old = self.len;
            self.mem.all_mut()[len..old].zeroize();
            self.len = len;
        }
    }

    /// Wipe and empty the buffer, keeping its memory.
    pub fn clear(&mut self) {
        self.truncate(0);
    }
}

impl Mem {
    fn new(cap: usize, hidden: bool) -> Mem {
        if cap == 0 {
            return Mem::Heap(Box::new([]));
        }
        let page = sys::page_size();
        let Some(size) = cap.checked_next_multiple_of(page) else {
            return Mem::Heap(vec![0; cap].into_boxed_slice());
        };
        if hidden && let Some(ptr) = sys::map_hidden(size) {
            return Mem::Pages {
                ptr,
                size,
                locked: true,
                hidden: true,
            };
        }
        match sys::map(size) {
            Some(ptr) => {
                let locked = sys::lock(ptr, size);
                if !locked {
                    not_locked();
                }
                Mem::Pages {
                    ptr,
                    size,
                    locked,
                    hidden: false,
                }
            }
            None => {
                not_locked();
                Mem::Heap(vec![0; cap].into_boxed_slice())
            }
        }
    }

    fn all(&self) -> &[u8] {
        match self {
            // SAFETY: `ptr` maps `size` readable, initialised (zeroed)
            // bytes owned by this value for its whole life.
            Mem::Pages { ptr, size, .. } => unsafe {
                std::slice::from_raw_parts(ptr.as_ptr(), *size)
            },
            Mem::Heap(b) => b,
        }
    }

    fn all_mut(&mut self) -> &mut [u8] {
        match self {
            // SAFETY: as above, and `&mut self` makes this the only borrow.
            Mem::Pages { ptr, size, .. } => unsafe {
                std::slice::from_raw_parts_mut(ptr.as_ptr(), *size)
            },
            Mem::Heap(b) => b,
        }
    }
}

impl Drop for Mem {
    fn drop(&mut self) {
        self.all_mut().zeroize();
        if let Mem::Pages {
            ptr,
            size,
            locked,
            hidden,
        } = *self
        {
            if hidden {
                sys::hidden_released(size);
            }
            if locked {
                sys::unlock(ptr, size);
            }
            #[cfg(test)]
            if tests::KEEP_MAPPED.with(|k| k.get()) {
                return; // Leaked on purpose, so a test can look at it.
            }
            sys::unmap(ptr, size);
        }
    }
}

/// Said once per process, and only with `VAULT_LOG=debug`.
fn not_locked() {
    static SAID: AtomicBool = AtomicBool::new(false);
    if !SAID.swap(true, Ordering::Relaxed)
        && std::env::var_os("VAULT_LOG").is_some_and(|v| v == "debug")
    {
        eprintln!(
            "debug: some secret memory could not be locked in RAM (memory lock limit); it may reach swap"
        );
    }
}

impl Default for SecretVec {
    fn default() -> Self {
        SecretVec::new()
    }
}

impl Deref for SecretVec {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl DerefMut for SecretVec {
    fn deref_mut(&mut self) -> &mut [u8] {
        self.as_mut_slice()
    }
}

impl AsRef<[u8]> for SecretVec {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

impl Clone for SecretVec {
    fn clone(&self) -> Self {
        let mut v = SecretVec {
            mem: Mem::new(self.len, self.is_hidden()),
            len: 0,
        };
        v.extend_from_slice(self.as_slice());
        v
    }
}

/// Constant time in the contents (the lengths are not secret).
impl PartialEq for SecretVec {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other)
    }
}

impl SecretVec {
    /// Compare contents in constant time; lengths are compared first.
    pub fn ct_eq(&self, other: &[u8]) -> bool {
        use subtle::ConstantTimeEq;
        self.len == other.len() && bool::from(self.as_slice().ct_eq(other))
    }
}

impl Eq for SecretVec {}

impl fmt::Debug for SecretVec {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SecretVec({} bytes)", self.len)
    }
}

impl Extend<u8> for SecretVec {
    fn extend<I: IntoIterator<Item = u8>>(&mut self, iter: I) {
        let iter = iter.into_iter();
        self.reserve(iter.size_hint().0);
        for b in iter {
            self.push(b);
        }
    }
}

impl<'a> Extend<&'a u8> for SecretVec {
    fn extend<I: IntoIterator<Item = &'a u8>>(&mut self, iter: I) {
        self.extend(iter.into_iter().copied());
    }
}

impl io::Write for SecretVec {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[cfg(unix)]
mod sys {
    use std::ptr::NonNull;

    pub fn page_size() -> usize {
        // SAFETY: sysconf only reads a system setting.
        let n = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        usize::try_from(n).ok().filter(|n| *n > 0).unwrap_or(4096)
    }

    pub fn map(size: usize) -> Option<NonNull<u8>> {
        // SAFETY: a new private anonymous mapping; no existing memory is
        // affected.
        let p = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANON,
                -1,
                0,
            )
        };
        if p == libc::MAP_FAILED {
            return None;
        }
        #[cfg(target_os = "linux")]
        // SAFETY: advice on the mapping just made; failure is harmless.
        unsafe {
            libc::madvise(p, size, libc::MADV_DONTDUMP);
            libc::madvise(p, size, libc::MADV_WIPEONFORK);
        }
        NonNull::new(p.cast())
    }

    /// A `memfd_secret` mapping: locked, and gone from the kernel's direct
    /// map. `None` where the kernel lacks it or the lock limit is reached.
    #[cfg(target_os = "linux")]
    pub fn map_hidden(size: usize) -> Option<NonNull<u8>> {
        if !lock_budget_allows(size) {
            return None;
        }
        let p = map_hidden_now(size);
        if p.is_none() {
            hidden_released(size);
        }
        p
    }

    #[cfg(target_os = "linux")]
    fn map_hidden_now(size: usize) -> Option<NonNull<u8>> {
        // SAFETY: memfd_secret takes a flags word and returns a new fd.
        let fd = unsafe { libc::syscall(libc::SYS_memfd_secret, libc::O_CLOEXEC) };
        let fd = i32::try_from(fd).ok().filter(|fd| *fd >= 0)?;
        let len = libc::off_t::try_from(size).ok()?;
        // SAFETY: `fd` is the new secret memory file, ours alone; it is
        // closed below, and the mapping keeps the memory alive.
        let p = unsafe {
            if libc::ftruncate(fd, len) != 0 {
                libc::close(fd);
                return None;
            }
            let p = libc::mmap(
                std::ptr::null_mut(),
                size,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                0,
            );
            libc::close(fd);
            p
        };
        if p == libc::MAP_FAILED {
            return None;
        }
        // A forked child gets no mapping of the key pages at all (this is a
        // shared mapping, where MADV_WIPEONFORK does not apply). If that
        // cannot be set, do not use the mapping.
        // SAFETY: advice on the mapping just made.
        if unsafe { libc::madvise(p, size, libc::MADV_DONTFORK) } != 0 {
            // SAFETY: as above.
            unsafe { libc::munmap(p, size) };
            return None;
        }
        // The mapping is locked by the kernel itself (VM_LOCKED; mlock on it
        // fails with ENOMEM). Fault every page in now, within the budget
        // checked above, rather than on first use of a key.
        let page = page_size();
        for off in (0..size).step_by(page) {
            // SAFETY: inside the mapping just made, which is writable.
            unsafe { std::ptr::write_volatile(p.cast::<u8>().add(off), 0) };
        }
        NonNull::new(p.cast())
    }

    /// Bytes of secret memory this process holds now.
    #[cfg(target_os = "linux")]
    static HIDDEN: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

    /// Take `size` bytes of this process's secret-memory budget, if there
    /// is room. Secret memory is charged to the user's RLIMIT_MEMLOCK
    /// (shared by all their processes, and not shown in `VmLck`) only when a
    /// page is first touched, and past the limit that touch is a SIGBUS. So
    /// a process uses at most a quarter of its limit, and at most 1 MiB
    /// (256 keys), leaving the rest for everyone else; unlimited: 64 MiB.
    #[cfg(target_os = "linux")]
    fn lock_budget_allows(size: usize) -> bool {
        use std::sync::atomic::Ordering;
        let mut r = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: an out-pointer to a local.
        if unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut r) } != 0 {
            return false;
        }
        let cap = if r.rlim_cur == libc::RLIM_INFINITY {
            64 << 20
        } else {
            usize::try_from(r.rlim_cur / 4)
                .unwrap_or(usize::MAX)
                .min(1 << 20)
        };
        let mut used = HIDDEN.load(Ordering::Acquire);
        loop {
            let Some(n) = used.checked_add(size).filter(|n| *n <= cap) else {
                return false;
            };
            match HIDDEN.compare_exchange_weak(used, n, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => return true,
                Err(now) => used = now,
            }
        }
    }

    /// Give back budget taken by [`lock_budget_allows`].
    #[cfg(target_os = "linux")]
    pub fn hidden_released(size: usize) {
        HIDDEN.fetch_sub(size, std::sync::atomic::Ordering::AcqRel);
    }

    #[cfg(not(target_os = "linux"))]
    pub fn hidden_released(_size: usize) {}

    #[cfg(not(target_os = "linux"))]
    pub fn map_hidden(_size: usize) -> Option<NonNull<u8>> {
        None
    }

    pub fn lock(p: NonNull<u8>, size: usize) -> bool {
        // SAFETY: `p..p+size` is a mapping of ours.
        unsafe { libc::mlock(p.as_ptr().cast(), size) == 0 }
    }

    pub fn unlock(p: NonNull<u8>, size: usize) {
        // SAFETY: as above.
        unsafe { libc::munlock(p.as_ptr().cast(), size) };
    }

    pub fn unmap(p: NonNull<u8>, size: usize) {
        // SAFETY: the mapping is ours and nothing refers to it any more.
        unsafe { libc::munmap(p.as_ptr().cast(), size) };
    }
}

#[cfg(windows)]
mod sys {
    use std::ptr::NonNull;

    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE, VirtualAlloc, VirtualFree,
        VirtualLock, VirtualUnlock,
    };
    use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};

    pub fn page_size() -> usize {
        // SAFETY: SYSTEM_INFO is plain data; GetSystemInfo fills it in.
        let si = unsafe {
            let mut si: SYSTEM_INFO = std::mem::zeroed();
            GetSystemInfo(&mut si);
            si
        };
        (si.dwPageSize as usize).max(4096)
    }

    pub fn map(size: usize) -> Option<NonNull<u8>> {
        // SAFETY: a new committed, zeroed region; no existing memory is affected.
        let p = unsafe {
            VirtualAlloc(
                std::ptr::null(),
                size,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        NonNull::new(p.cast())
    }

    pub fn map_hidden(_size: usize) -> Option<NonNull<u8>> {
        None
    }

    pub fn hidden_released(_size: usize) {}

    pub fn lock(p: NonNull<u8>, size: usize) -> bool {
        // SAFETY: `p..p+size` is a committed region of ours.
        unsafe { VirtualLock(p.as_ptr().cast(), size) != 0 }
    }

    pub fn unlock(p: NonNull<u8>, size: usize) {
        // SAFETY: as above.
        unsafe { VirtualUnlock(p.as_ptr().cast(), size) };
    }

    pub fn unmap(p: NonNull<u8>, _size: usize) {
        // SAFETY: the region is ours and nothing refers to it any more;
        // MEM_RELEASE takes size 0.
        unsafe { VirtualFree(p.as_ptr().cast(), 0, MEM_RELEASE) };
    }
}

#[cfg(not(any(unix, windows)))]
mod sys {
    use std::ptr::NonNull;

    pub fn page_size() -> usize {
        4096
    }
    pub fn map(_size: usize) -> Option<NonNull<u8>> {
        None
    }
    pub fn map_hidden(_size: usize) -> Option<NonNull<u8>> {
        None
    }
    pub fn hidden_released(_size: usize) {}
    pub fn lock(_p: NonNull<u8>, _size: usize) -> bool {
        false
    }
    pub fn unlock(_p: NonNull<u8>, _size: usize) {}
    pub fn unmap(_p: NonNull<u8>, _size: usize) {}
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    /// Tests that use up the secret-memory budget run one at a time.
    #[cfg(target_os = "linux")]
    static BUDGET: std::sync::Mutex<()> = std::sync::Mutex::new(());

    thread_local! {
        /// Keep dropped pages mapped (leaked) so a test can check they were wiped.
        pub(crate) static KEEP_MAPPED: Cell<bool> = const { Cell::new(false) };
    }

    /// Whether the bytes at `p` are all zero. The pages must still be mapped.
    fn all_zero((p, n): (*const u8, usize)) -> bool {
        // SAFETY: the caller kept the pages mapped (KEEP_MAPPED); volatile
        // so the reads are not assumed from earlier writes.
        (0..n).all(|i| unsafe { std::ptr::read_volatile(p.add(i)) } == 0)
    }

    /// The soft RLIMIT_MEMLOCK, or `None` for unlimited.
    #[cfg(target_os = "linux")]
    fn memlock_limit() -> Option<u64> {
        let mut r = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: an out-pointer to a local.
        assert_eq!(unsafe { libc::getrlimit(libc::RLIMIT_MEMLOCK, &mut r) }, 0);
        (r.rlim_cur != libc::RLIM_INFINITY).then_some(r.rlim_cur)
    }

    #[test]
    fn grows_and_keeps_its_bytes() {
        let mut v = SecretVec::with_capacity(3);
        v.extend_from_slice(b"abc");
        for i in 0..10_000u32 {
            v.push(i as u8);
        }
        assert_eq!(&v[..3], b"abc");
        assert_eq!(v.len(), 10_003);
        v.truncate(2);
        assert_eq!(v.as_slice(), b"ab");
        assert_eq!(v.clone(), SecretVec::from_slice(b"ab"));
        assert!(v.ct_eq(b"ab") && !v.ct_eq(b"ac") && !v.ct_eq(b"abc"));
        assert_eq!(format!("{v:?}"), "SecretVec(2 bytes)");
    }

    #[test]
    fn wiped_after_drop_and_after_regrow() {
        KEEP_MAPPED.with(|k| k.set(true));
        let mut v = SecretVec::with_capacity(16);
        v.extend_from_slice(&[0xAA; 16]);
        let before = v.raw();
        assert!(!all_zero(before));
        // Regrowing moves the bytes and wipes the old pages.
        v.extend_from_slice(&[0xBB; 100_000]);
        assert_ne!(v.raw().0, before.0);
        assert!(all_zero(before), "old pages not wiped on regrow");
        let after = v.raw();
        drop(v);
        assert!(all_zero(after), "pages not wiped on drop");
        // Truncation wipes the tail.
        let mut t = SecretVec::from_slice(&[7; 64]);
        t.truncate(8);
        let (p, _) = t.raw();
        assert!(all_zero((p.wrapping_add(8), 56)));
        KEEP_MAPPED.with(|k| k.set(false));
    }

    #[test]
    fn small_buffers_are_locked_where_the_limit_allows() {
        let v = SecretVec::from_slice(&[7; 32]);
        assert!(v.capacity() >= 32);
        // A page is well inside a limit of 1 MiB or more; under a smaller
        // one (0 on some CI runners) it may be unlocked, which is allowed.
        #[cfg(target_os = "linux")]
        if memlock_limit().is_none_or(|l| l >= 1 << 20) {
            assert!(v.is_locked());
        }
        let mut h = SecretVec::hidden(32);
        h.extend_from_slice(&[9; 32]);
        assert_eq!(h.as_slice(), &[9; 32]);
        assert!(h.is_locked() || !h.is_hidden());
    }

    /// Whether this kernel gives out `memfd_secret` memory to us now.
    #[cfg(target_os = "linux")]
    fn memfd_secret_works() -> bool {
        // SAFETY: as in `sys::map_hidden`; the fd is closed at once.
        let fd = unsafe { libc::syscall(libc::SYS_memfd_secret, libc::O_CLOEXEC) };
        if fd < 0 {
            return false;
        }
        // SAFETY: our own new fd.
        unsafe { libc::close(fd as i32) };
        true
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn keys_are_hidden_where_the_kernel_allows() {
        let _one = BUDGET.lock().unwrap_or_else(|p| p.into_inner());
        if !memfd_secret_works() || memlock_limit().is_some_and(|l| l < 1 << 20) {
            eprintln!("skipped: memfd_secret is not available here");
            return;
        }
        let mut h = SecretVec::hidden(32);
        h.extend_from_slice(&[5; 32]);
        assert!(h.is_hidden() && h.is_locked());
        assert_eq!(h.as_slice(), &[5; 32]);
    }

    /// Many keys past the lock limit: the later ones fall back to plain
    /// pages instead of a SIGBUS on first touch.
    #[cfg(target_os = "linux")]
    #[test]
    fn many_hidden_keys_never_crash() {
        let _one = BUDGET.lock().unwrap_or_else(|p| p.into_inner());
        let n = match memlock_limit() {
            Some(l) => (l as usize / 4096 + 64).min(20_000),
            None => 256,
        };
        let keys: Vec<SecretVec> = (0..n)
            .map(|i| {
                let mut k = SecretVec::hidden(32);
                k.extend_from_slice(&[i as u8; 32]);
                k
            })
            .collect();
        assert!(keys.iter().enumerate().all(|(i, k)| k[0] == i as u8));
    }

    /// A forked child sees zeros in plain buffers and no mapping at all for
    /// hidden ones.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_forked_child_does_not_get_the_secrets() {
        let mut plain = SecretVec::with_capacity(32);
        plain.extend_from_slice(&[0x5A; 32]);
        let mut hidden = SecretVec::hidden(32);
        hidden.extend_from_slice(&[0x5A; 32]);
        let (pp, _) = plain.raw();
        let (hp, hn) = hidden.raw();
        let hidden_pages = hidden.is_hidden();
        // SAFETY: the child only reads memory, calls madvise and _exit,
        // all async-signal-safe; it never returns into the test harness.
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0);
        if pid == 0 {
            // SAFETY: still mapped in the child (WIPEONFORK zeroes it).
            let plain_zero = (0..32).all(|i| unsafe { std::ptr::read_volatile(pp.add(i)) } == 0);
            // A missing mapping makes madvise fail with ENOMEM.
            // SAFETY: madvise only reports on the range.
            let hidden_gone =
                !hidden_pages || unsafe { libc::madvise(hp as *mut _, hn, libc::MADV_NORMAL) } != 0;
            let ok = plain_zero && hidden_gone;
            // SAFETY: leave the child at once.
            unsafe { libc::_exit(if ok { 0 } else { 1 }) };
        }
        let mut status = 0;
        // SAFETY: waiting for our own child.
        assert_eq!(unsafe { libc::waitpid(pid, &mut status, 0) }, pid);
        assert!(
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0,
            "the child could read secret pages"
        );
        assert_eq!(plain.as_slice(), &[0x5A; 32], "the parent keeps its copy");
    }

    /// Run in a child by `works_unlocked_past_the_lock_limit`.
    #[cfg(unix)]
    #[test]
    #[ignore = "run as a child process by works_unlocked_past_the_lock_limit"]
    fn lock_limit_child() {
        if std::env::var_os("VAULT_SECMEM_TEST_CHILD").is_none() {
            return;
        }
        let zero = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        // SAFETY: a pointer to a local.
        assert_eq!(unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &zero) }, 0);
        let mut v = SecretVec::from_slice(&[1; 100]);
        let mut h = SecretVec::hidden(32);
        h.extend_from_slice(&[2; 32]);
        v.extend_from_slice(&[3; 5000]);
        assert!(!v.is_locked() && !h.is_hidden());
        assert_eq!(&v[..100], &[1; 100]);
        assert_eq!(h.as_slice(), &[2; 32]);
        println!("lock-limit-ok");
    }

    #[cfg(unix)]
    #[test]
    fn works_unlocked_past_the_lock_limit() {
        let out = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::lock_limit_child",
                "--ignored",
                "--nocapture",
            ])
            .env("VAULT_SECMEM_TEST_CHILD", "1")
            .output()
            .unwrap();
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && text.contains("lock-limit-ok"),
            "{text}"
        );
    }

    #[test]
    fn writes_and_extends() {
        use std::io::Write;
        let mut v = SecretVec::new();
        write!(v, "{}", "x".repeat(5000)).unwrap();
        v.extend(b"yz".iter());
        assert_eq!(v.len(), 5002);
        assert!(v.ends_with(b"xyz"));
        assert!(SecretVec::zeroed(10).iter().all(|b| *b == 0));
    }
}
