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
//!   kernel's own map. The kernel cannot read them either, so a hidden
//!   buffer must never be handed to a system call (`write`, `read`): use it
//!   for keys only. While any such page exists the kernel will not hibernate.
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
            ptr, size, locked, ..
        } = *self
        {
            if locked {
                sys::unlock(ptr, size);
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

impl PartialEq for SecretVec {
    fn eq(&self, other: &Self) -> bool {
        self.as_slice() == other.as_slice()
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
        // The pages are faulted in on first touch, which fails (SIGBUS) past
        // the lock limit: touch them now, while a failure can still be
        // refused. mlock does that, and reports the limit.
        // SAFETY: the mapping just made, `size` bytes.
        if unsafe { libc::mlock(p, size) } != 0 {
            // SAFETY: as above.
            unsafe { libc::munmap(p, size) };
            return None;
        }
        NonNull::new(p.cast())
    }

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
    pub fn lock(_p: NonNull<u8>, _size: usize) -> bool {
        false
    }
    pub fn unlock(_p: NonNull<u8>, _size: usize) {}
    pub fn unmap(_p: NonNull<u8>, _size: usize) {}
}

#[cfg(test)]
mod tests {
    use super::*;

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
        assert_eq!(format!("{v:?}"), "SecretVec(2 bytes)");
    }

    #[test]
    fn small_buffers_are_locked_where_the_limit_allows() {
        let v = SecretVec::from_slice(&[7; 32]);
        assert!(v.capacity() >= 32);
        // A page or two is well inside even an 8 MiB limit; on Unix and
        // Windows it is locked unless the limit is zero.
        #[cfg(any(target_os = "linux", windows))]
        assert!(v.is_locked());
        let mut h = SecretVec::hidden(32);
        h.extend_from_slice(&[9; 32]);
        assert_eq!(h.as_slice(), &[9; 32]);
        assert!(h.is_locked() || !h.is_hidden());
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
