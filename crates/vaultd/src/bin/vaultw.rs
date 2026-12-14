//! `vaultw`: starts `vaultd` (and the `vault-sync` helper, when installed) in
//! the background on Windows, with no console window, logging to
//! `%LOCALAPPDATA%\vault\state\vaultd.log` and `vault-sync.log`. This is what the
//! installer runs at sign-in. Arguments are passed on to `vaultd`.
//!
//! vaultd still runs as the signed-in user, never elevated: its pipe and keys
//! belong to that user (docs/windows.md).

#![forbid(unsafe_code)]
// No console window of its own either.
#![cfg_attr(windows, windows_subsystem = "windows")]

/// The log is restarted past this size; the previous one is kept as `.old`.
#[cfg(windows)]
const MAX_LOG: u64 = 1 << 20;

#[cfg(windows)]
fn main() {
    // It holds no secrets, but every program of the suite is hardened alike.
    vault_ipc::harden::harden_client("vaultw");

    let Ok(exe) = std::env::current_exe() else {
        std::process::exit(2)
    };
    let dir = vault_ipc::local::state_dir();
    let _ = std::fs::create_dir_all(&dir);
    // The cloud sync helper (docs/cloud-sync.md) starts with vaultd. Until
    // cloud sync is set up it only waits, and it is not in an older install.
    let helper = exe.with_file_name("vault-sync.exe");
    if helper.exists() {
        let _ = start(&helper, &[], &dir.join("vault-sync.log"));
    }
    let vaultd = exe.with_file_name("vaultd.exe");
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if start(&vaultd, &args, &dir.join("vaultd.log")).is_err() {
        std::process::exit(2)
    }
}

/// Run `program` with no window, its output appended to `log`.
#[cfg(windows)]
fn start(
    program: &std::path::Path,
    args: &[std::ffi::OsString],
    log: &std::path::Path,
) -> std::io::Result<()> {
    use std::fs::{self, OpenOptions};
    use std::os::windows::process::CommandExt;
    use std::process::{Command, Stdio};

    // CREATE_NO_WINDOW: the program gets a console (and so do the programs it
    // starts) but no window shows it.
    const CREATE_NO_WINDOW: u32 = 0x0800_0000;

    if fs::metadata(log).is_ok_and(|m| m.len() > MAX_LOG) {
        let _ = fs::rename(log, log.with_extension("log.old"));
    }
    let out = OpenOptions::new().create(true).append(true).open(log);
    let (stdout, stderr) = match out.as_ref().map(|f| (f.try_clone(), f.try_clone())) {
        Ok((Ok(a), Ok(b))) => (Stdio::from(a), Stdio::from(b)),
        _ => (Stdio::null(), Stdio::null()),
    };
    Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(stderr)
        .creation_flags(CREATE_NO_WINDOW)
        .spawn()
        .map(drop)
}

#[cfg(not(windows))]
fn main() {
    eprintln!("vaultw is for Windows; elsewhere run vaultd from systemd (docs/vaultd.md)");
    std::process::exit(2)
}
