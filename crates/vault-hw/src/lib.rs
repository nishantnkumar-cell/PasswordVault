//! Hardware unlock factors. Real implementations talk to devices; tests use
//! the soft ones in `soft`. Kept apart from `vaultd` so the FIDO2 code builds
//! and can be checked on any OS (`cargo run -p vault-hw --example fido2-check`).

use vault_core::HwKey;

#[cfg(all(feature = "tpm", any(target_os = "macos", test)))]
pub mod enclave;
#[cfg(feature = "fido2")]
pub mod fido2;
#[cfg(windows)]
pub mod hello;
#[cfg(target_os = "macos")]
pub mod pasteboard;
#[cfg(feature = "phone")]
pub mod phone;
pub mod protect;
pub mod soft;
#[cfg(target_os = "macos")]
pub mod touchid;
#[cfg(all(feature = "tpm", target_os = "linux"))]
pub mod tpm;
#[cfg(all(feature = "tpm", any(windows, test)))]
pub mod tpm2;
#[cfg(all(feature = "fido2", windows))]
pub mod webauthn;
#[cfg(all(feature = "tpm", windows))]
pub mod wintpm;

/// The TPM tests share one simulator, and one of them changes PCR 7.
#[cfg(test)]
pub(crate) static TPM_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub type HwResult<T> = Result<T, String>;

/// The relying party ID of every security key and phone passkey slot the
/// vault makes; fixed, since changing it changes the derived secret.
pub const RP_ID: &str = "vault.local";

/// Starts every TPM slot blob made on Windows (`wintpm`). Blobs made on
/// Linux (`tpm`) start with a small length instead, so the two never collide.
pub const WIN_TPM_PREFIX: &[u8] = b"VWTPM";
/// A Windows blob made by earlier versions: the secret wrapped with a TPM RSA key,
/// which a quantum computer could unwrap from the vault file alone. No longer
/// made and no longer unlocks; such slots are kept in the file (so sync does
/// not lose them) until the person removes them.
pub const WIN_TPM_MAGIC: &[u8] = vault_core::OLD_WIN_TPM_MAGIC;
/// A Windows blob sealed by the TPM under Windows' storage key (`tpm2`).
pub const WIN_TPM_SEALED: &[u8] = b"VWTPM2";

/// Starts every slot blob made by a Mac's Secure Enclave (`enclave`).
pub const MAC_SE_MAGIC: &[u8] = b"VMSEP1";

/// Whether a TPM slot blob depends on public-key cryptography that a quantum
/// computer could break (an old `VWTPM1` Windows slot). Such a slot no longer
/// unlocks ([`OLD_WIN_TPM_REFUSED`]); setting up Windows Hello again makes a
/// sealed one.
pub fn tpm_blob_is_classical(blob: &[u8]) -> bool {
    blob.starts_with(WIN_TPM_MAGIC)
}

/// How slot lists name an old `VWTPM1` slot.
pub use vault_core::OLD_WIN_TPM_SLOT;

/// Why `vault revoke` refuses to keep an old `VWTPM1` slot.
pub const OLD_WIN_TPM_NOT_KEPT: &str =
    "an old Windows Hello slot can't be kept; set up Windows Hello again";

/// Why an old `VWTPM1` slot does not unlock.
pub const OLD_WIN_TPM_REFUSED: &str = "this is an old Windows Hello slot, which no longer \
     unlocks the vault (its RSA key could be broken by a future quantum computer); unlock \
     with your master password or recovery code, then remove it and set up Windows Hello again";

/// What this system calls its "this device" chip, for messages.
pub const DEVICE_CHIP_NAME: &str = if cfg!(target_os = "macos") {
    "Secure Enclave"
} else {
    "TPM"
};

/// What this system calls its presence check, for messages.
pub const PRESENCE_NAME: &str = if cfg!(target_os = "macos") {
    "Touch ID"
} else if cfg!(windows) {
    "Windows Hello"
} else {
    "your login password or fingerprint"
};

pub const MAC_SE_HINT: &str =
    "this slot was made by a Mac's Secure Enclave; it works only on that Mac";
pub const LINUX_TPM_HINT: &str =
    "this TPM slot was made on Linux; Windows cannot use it, even on the same computer";
pub const WIN_TPM_HINT: &str =
    "this TPM slot was made on Windows; Linux cannot use it, even on the same computer";

/// A FIDO2 authenticator with the hmac-secret extension.
pub trait Fido2: Send {
    /// Create a non-discoverable credential with hmac-secret. Returns its ID.
    fn enroll(&self, rp_id: &str, pin: Option<&str>, require_uv: bool) -> HwResult<Vec<u8>>;
    /// hmac-secret output for the salt `prf_salt(prf_input)`, the WebAuthn PRF
    /// construction (Windows' WebAuthn API applies it itself). UV is performed
    /// iff `require_uv`, which selects the authenticator's CredRandomWithUV or
    /// WithoutUV.
    fn hmac_secret(
        &self,
        rp_id: &str,
        credential_id: &[u8],
        prf_input: &[u8; 32],
        pin: Option<&str>,
        require_uv: bool,
    ) -> HwResult<HwKey>;
}

/// A TPM 2.0 that can seal a secret to itself.
pub trait Tpm: Send {
    /// Seal `secret`; returns the opaque blob stored in the keyslot.
    fn seal(&self, secret: &[u8; 32], pin: Option<&str>, bind_pcr7: bool) -> HwResult<Vec<u8>>;
    /// Unseal a blob from `seal`.
    fn unseal(&self, blob: &[u8], pin: Option<&str>, bind_pcr7: bool) -> HwResult<HwKey>;
}

/// The operating system's own check that the user is at the computer
/// (Windows Hello, Touch ID on macOS, or polkit on Linux, which `vaultd`
/// supplies). It yields no secret, so it only approves a quick unlock
/// of a key the daemon still holds; it never opens a vault on its own.
pub trait Presence: Send + Sync {
    /// Whether the check is set up and usable for this user.
    fn check_available(&self) -> HwResult<()>;
    /// Ask the user, showing `message`. Ok only if the OS verified them.
    fn verify(&self, message: &str) -> HwResult<()>;
    /// [`Presence::check_available`] for a request from the client process
    /// `peer`. Checks tied to the desktop (Windows Hello, Touch ID) ignore
    /// it; polkit on Linux asks in that process's session.
    fn check_available_for(&self, peer: Option<u32>) -> HwResult<()> {
        let _ = peer;
        self.check_available()
    }
    /// [`Presence::verify`] for a request from the client process `peer`.
    fn verify_for(&self, message: &str, peer: Option<u32>) -> HwResult<()> {
        let _ = peer;
        self.verify(message)
    }
}

/// The factors this daemon can use.
pub struct Hardware {
    pub fido2: Option<Box<dyn Fido2>>,
    pub tpm: Option<Box<dyn Tpm>>,
    pub presence: Option<std::sync::Arc<dyn Presence>>,
}

impl Hardware {
    /// Real devices, where compiled in.
    pub fn system() -> Hardware {
        Hardware {
            #[cfg(feature = "fido2")]
            fido2: Some(system_fido2()),
            #[cfg(not(feature = "fido2"))]
            fido2: None,
            #[cfg(all(feature = "tpm", target_os = "linux"))]
            tpm: Some(Box::new(tpm::SystemTpm)),
            #[cfg(all(feature = "tpm", windows))]
            tpm: Some(Box::new(wintpm::WinTpm)),
            #[cfg(all(feature = "tpm", target_os = "macos"))]
            tpm: Some(Box::new(enclave::SecureEnclave)),
            #[cfg(not(all(
                feature = "tpm",
                any(target_os = "linux", windows, target_os = "macos")
            )))]
            tpm: None,
            #[cfg(windows)]
            presence: Some(std::sync::Arc::new(hello::WinHello)),
            #[cfg(target_os = "macos")]
            presence: Some(std::sync::Arc::new(touchid::TouchId)),
            #[cfg(not(any(windows, target_os = "macos")))]
            presence: None,
        }
    }
}

/// The program an environment variable (`VAULT_PROMPT`, `VAULT_GUI`,
/// `VAULT_SE_HELPER`) points at, if it is safe to run from the daemon.
///
/// These helpers run with the daemon's trust (they see unlock prompts and
/// secure-enclave input), so a path from the environment is used only when it
/// is absolute, is a regular file, and (on Unix) is not writable by group or
/// others and belongs to the same user as the daemon or to root. Otherwise
/// it is ignored with a message on stderr and the helper next to the daemon
/// is used.
pub fn helper_override(var: &str) -> Option<std::path::PathBuf> {
    let path = std::path::PathBuf::from(std::env::var_os(var)?);
    match check_helper(&path) {
        Ok(()) => {
            eprintln!("vaultd: using {var}={}", path.display());
            Some(path)
        }
        Err(why) => {
            eprintln!("vaultd: ignoring {var}={}: {why}", path.display());
            None
        }
    }
}

fn check_helper(path: &std::path::Path) -> Result<(), &'static str> {
    if !path.is_absolute() {
        return Err("it is not an absolute path");
    }
    let meta = std::fs::metadata(path).map_err(|_| "it cannot be read")?;
    if !meta.is_file() {
        return Err("it is not a file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if meta.mode() & 0o022 != 0 {
            return Err("it is writable by other users");
        }
        let own = std::env::current_exe()
            .and_then(std::fs::metadata)
            .map(|m| m.uid())
            .map_err(|_| "this program's own owner is unknown")?;
        if meta.uid() != own && meta.uid() != 0 {
            return Err("it is owned by another user");
        }
    }
    Ok(())
}

/// The security key backend for this system. On Windows that is the WebAuthn
/// API (webauthn.dll), which needs no administrator rights, when it is new
/// enough for hmac-secret; otherwise, or with `VAULT_FIDO2=hid`, direct USB
/// HID, which Windows allows only to administrators.
#[cfg(feature = "fido2")]
pub fn system_fido2() -> Box<dyn Fido2> {
    #[cfg(windows)]
    if std::env::var_os("VAULT_FIDO2").is_none_or(|v| v != "hid") && webauthn::available() {
        return Box::new(webauthn::WinFido2);
    }
    Box::new(fido2::HidFido2)
}

/// The hmac-secret salt for a slot: the WebAuthn PRF construction (format.md 4.2).
pub fn prf_salt(prf_input: &[u8; 32]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::new()
        .chain_update(b"WebAuthn PRF")
        .chain_update([0u8])
        .chain_update(prf_input)
        .finalize()
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_rsa_wrapped_windows_blobs_are_classical() {
        assert!(tpm_blob_is_classical(b"VWTPM1\x01\x00\x00"));
        assert!(!tpm_blob_is_classical(b"VWTPM2\x00\x00"));
        // Linux blobs start with a small length.
        assert!(!tpm_blob_is_classical(&[0x4e, 0x00, 0x00, 0x08]));
    }
}

#[cfg(all(test, unix))]
mod helper_tests {
    use super::check_helper;
    use std::os::unix::fs::PermissionsExt;

    #[test]
    fn helper_paths_must_be_absolute_private_files() {
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("prompt");
        std::fs::write(&f, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(check_helper(&f).is_ok());
        assert!(check_helper(std::path::Path::new("prompt")).is_err());
        assert!(check_helper(dir.path()).is_err());
        assert!(check_helper(&dir.path().join("missing")).is_err());
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o777)).unwrap();
        assert!(check_helper(&f).is_err());
    }
}
