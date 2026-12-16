//! A 32-byte key kept encrypted in memory while it is not in use. On Windows
//! that is `CryptProtectMemory`, whose key never leaves the kernel, so the
//! bytes are useless in a crash dump, the page file or a memory scan from
//! outside the process. Everywhere the bytes sit in a locked page of their
//! own ([`vault_core::SecretVec::hidden`]: on Linux `memfd_secret`, out of
//! even the kernel's reach, where available) and are wiped on drop.

use vault_core::{HwKey, SecretVec};

pub struct ProtectedKey(SecretVec);

impl ProtectedKey {
    /// Take `key` and protect it.
    pub fn new(mut key: [u8; 32]) -> ProtectedKey {
        let mut v = SecretVec::hidden(32);
        v.extend_from_slice(&key);
        zeroize::Zeroize::zeroize(&mut key);
        let mut p = ProtectedKey(v);
        p.protect();
        p
    }

    /// Protect a copy of `key`, taken straight from where it is, so no other
    /// plain copy is made on the stack. The caller still wipes `key`.
    pub fn from_ref(key: &[u8; 32]) -> ProtectedKey {
        let mut v = SecretVec::hidden(32);
        v.extend_from_slice(key);
        let mut p = ProtectedKey(v);
        p.protect();
        p
    }

    /// Run `f` with the plain key, protecting it again afterwards.
    pub fn with<T>(&mut self, f: impl FnOnce(&HwKey) -> T) -> T {
        self.unprotect();
        let mut bytes: [u8; 32] = self.0.as_slice().try_into().expect("32 bytes");
        let k = HwKey::new(bytes);
        zeroize::Zeroize::zeroize(&mut bytes);
        self.protect();
        f(&k)
    }

    #[cfg(windows)]
    fn protect(&mut self) {
        use windows_sys::Win32::Security::Cryptography::{
            CRYPTPROTECTMEMORY_SAME_PROCESS, CryptProtectMemory,
        };
        // SAFETY: 32 bytes we own, a multiple of the 16-byte block size.
        let ok = unsafe {
            CryptProtectMemory(
                self.0.as_mut_ptr().cast(),
                32,
                CRYPTPROTECTMEMORY_SAME_PROCESS,
            )
        };
        assert!(ok != 0, "CryptProtectMemory failed");
    }

    #[cfg(windows)]
    fn unprotect(&mut self) {
        use windows_sys::Win32::Security::Cryptography::{
            CRYPTPROTECTMEMORY_SAME_PROCESS, CryptUnprotectMemory,
        };
        // SAFETY: as in `protect`.
        let ok = unsafe {
            CryptUnprotectMemory(
                self.0.as_mut_ptr().cast(),
                32,
                CRYPTPROTECTMEMORY_SAME_PROCESS,
            )
        };
        assert!(ok != 0, "CryptUnprotectMemory failed");
    }

    #[cfg(not(windows))]
    fn protect(&mut self) {}

    #[cfg(not(windows))]
    fn unprotect(&mut self) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let mut p = ProtectedKey::new([3; 32]);
        assert!(p.with(|k| k.ct_eq(&[3; 32])));
        assert!(p.with(|k| k.ct_eq(&[3; 32])));
        #[cfg(windows)]
        assert_ne!(p.0.as_slice(), &[3; 32]);
    }
}
