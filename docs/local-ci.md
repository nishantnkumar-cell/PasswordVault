# Checking a change before you push

GitHub's runners are sometimes slow (jobs can queue for an hour). Most
failures are formatting, clippy, tests or advisories, and you can find those
on your own computer.

| What | Command | Time |
| --- | --- | --- |
| Linux checks (fmt, versions, clippy, tests) | `tools/ci-local.sh` | about 6 minutes the first time, less after |
| The same plus cargo deny, cargo audit, extension and sync-server tests | `tools/ci-local.sh --full` | a few minutes more |
| Run the fast checks before every push | `tools/ci-local.sh --install-hook` | |
| Build and test on your MacBook or a Windows virtual machine | `tools/ci-remote.sh HOST` | depends on the machine |

`tools/ci-remote.sh` sends your current commit to the other machine over ssh
and runs clippy and the tests there. It does not push to GitHub and does not
send uncommitted work.

## Windows without a spare PC

Run Windows in a virtual machine on this computer (QEMU with KVM, or
VirtualBox). Microsoft publishes free evaluation images of Windows 11 for
development. Inside it install Git, Rust (MSVC toolchain, with the Visual
Studio Build Tools) and the OpenSSH server, then `tools/ci-remote.sh` can
reach it by name like any other machine. Use a snapshot so each run starts
clean. Installers and signing are not covered (see windows.md).

## Mac and iPhone

The MacBook runs the Rust checks through `tools/ci-remote.sh`. The iOS app
needs Xcode on the Mac itself, and installing it on a phone needs the owner
at the Mac (macos-signing.md).

## What this does not replace

Android emulator tests, iOS builds, the Windows and macOS installers and the
container jobs still run only on GitHub.

## Android emulator on this computer

`tools/ci-android.sh [AVD]` builds the app, starts the emulator without a
window (needs `/dev/kvm`), runs the same UI tour as the android-ui CI job and
shuts the emulator down. Screenshots are in `mobile/android/build/screenshots`.
It needs the Rust Android standard libraries, so Rust must come from `rustup`
with `rustup target add aarch64-linux-android x86_64-linux-android`; a Rust
installed by the distribution's package manager cannot add them, and the
script says so.
