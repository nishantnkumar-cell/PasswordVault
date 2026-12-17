//! `vaultd`: owns the vault file, holds keys while unlocked, talks to
//! hardware factors and serves paired clients over a Unix socket or a
//! Windows named pipe.

pub mod actlog;
pub mod approve;
pub mod breach;
pub mod daemon;
#[cfg(all(
    any(feature = "logind", feature = "polkit", feature = "secret-service"),
    target_os = "linux"
))]
pub mod dbus;
pub mod healthjob;
pub use vault_hw as hw;
#[cfg(all(feature = "logind", target_os = "linux"))]
pub mod logind;
#[cfg(target_os = "macos")]
pub mod macsession;
pub mod panic;
pub mod passkeys;
pub mod pgp;
pub mod phishing;
#[cfg(all(feature = "polkit", target_os = "linux"))]
pub mod polkit;
#[cfg(all(feature = "secret-service", target_os = "linux"))]
pub mod secret_service;
pub mod server;
pub mod shared;
pub mod ssh;
pub mod store;
pub mod sync;
#[cfg(windows)]
pub mod winsession;
