//! Vault file format, key hierarchy and keyslots.
//!
//! This crate is the audit target. It does no I/O and touches no hardware:
//! callers pass in file bytes, passwords and hardware-derived secrets, and get
//! back file bytes. The format is specified in `docs/format.md`; section
//! numbers in comments refer to that document.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// Locked, wiped-on-drop bytes: decrypted items come back in one.
pub use vault_secmem::SecretVec;

pub mod actlog;
pub mod breach;
mod clock;
pub mod collection;
mod crypto;
pub mod device;
pub mod emergency;
mod error;
mod format;
pub mod fuse;
pub mod generator;
pub mod health;
pub mod identity;
pub mod item;
mod merge;
pub mod origin;
pub mod passkey;
mod recovery;
pub mod registry;
pub mod release;
mod rng;
pub mod seal;
mod secret;
pub mod send;
pub mod shamir;
pub mod sheet;
pub mod signal;
pub mod totp;
pub mod travel;
pub mod twofa;
mod vault;
pub mod xbox;
pub mod xwing;

pub use clock::DeviceId;
pub use error::Error;
pub use format::{
    Argon2Params, FORMAT_VERSION, Factor, KDF_MAX_M_KIB, KdfCost, KeyslotMeta, MAGIC,
    OLD_WIN_TPM_MAGIC, OLD_WIN_TPM_SLOT, ParsedVault, PcrPolicy, SlotId,
};
pub use merge::{MergeReport, Resolve};
pub use recovery::{RECOVERY_CODE_CHARS, RecoveryCode, group_recovery_input, recovery_chars};
pub use rng::{OsRandom, SecureRandom};
pub use secret::HwKey;
pub use vault::{ItemId, ParkedKey, Unlock, Vault};

#[cfg(test)]
mod tests;
