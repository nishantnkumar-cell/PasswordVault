use zeroize::{Zeroize, ZeroizeOnDrop};

/// A 256-bit secret key (master, vault and item keys) in a page of its own
/// that is locked in RAM and, on Linux where `memfd_secret` is available,
/// hidden from the kernel too ([`vault_secmem::SecretVec::hidden`]). Wiped
/// on drop; deliberately not `Debug`, `Clone` or `Serialize`. Its bytes are
/// only ever read by crypto code in this process, never passed to a system
/// call.
pub(crate) struct Key(vault_secmem::SecretVec);

impl Key {
    pub(crate) fn from_bytes(mut bytes: [u8; 32]) -> Self {
        let mut v = vault_secmem::SecretVec::hidden(32);
        v.extend_from_slice(&bytes);
        bytes.zeroize();
        Key(v)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        self.0
            .as_slice()
            .try_into()
            .expect("a key is always 32 bytes")
    }

    pub(crate) fn copy(&self) -> Key {
        Key(self.0.clone())
    }

    pub(crate) fn ct_eq(&self, other: &Key) -> bool {
        use subtle::ConstantTimeEq;
        self.as_bytes().ct_eq(other.as_bytes()).into()
    }
}

/// A 32-byte secret from a hardware factor: a FIDO2 hmac-secret output or a
/// TPM-unsealed secret (section 4.2). Zeroized on drop.
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct HwKey([u8; 32]);

impl HwKey {
    /// Wrap a hardware-derived secret. The caller should zeroize its own copy.
    pub fn new(bytes: [u8; 32]) -> Self {
        HwKey(bytes)
    }

    /// Constant-time comparison, for callers that verify a factor round-trips.
    pub fn ct_eq(&self, other: &[u8; 32]) -> bool {
        use subtle::ConstantTimeEq;
        self.0.ct_eq(other).into()
    }

    /// Constant-time comparison of two hardware secrets.
    pub fn ct_eq_key(&self, other: &HwKey) -> bool {
        self.ct_eq(&other.0)
    }

    pub(crate) fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// The secret itself, for a client that ran the factor (a phone passkey)
    /// and hands its output to the daemon. Copy it only into zeroized memory.
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}
