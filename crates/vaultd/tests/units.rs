//! The systemd units' syscall filters allow every call Vault's own code
//! makes for secret memory (vault-secmem, vault_ipc::harden). A missing one
//! once made vaultd crash on the first unlock (SIGSYS on memfd_secret).

use std::path::PathBuf;
use std::process::Command;

/// Calls the secret-memory and hardening code makes, and the @group of
/// `@system-service` that has each (or `None`: it must be named itself).
const NEEDED: &[(&str, Option<&str>)] = &[
    ("memfd_secret", None),
    ("mmap", Some("@default")),
    ("munmap", Some("@default")),
    ("mlock", Some("@memlock")),
    ("munlock", Some("@memlock")),
    ("mlockall", Some("@memlock")),
    ("madvise", Some("@system-service")),
    ("ftruncate", Some("@file-system")),
    ("prlimit64", Some("@default")),
    ("prctl", Some("@process")),
];

fn units() -> Vec<(String, String)> {
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../contrib/systemd");
    let mut out = Vec::new();
    for e in std::fs::read_dir(&dir).unwrap() {
        let p = e.unwrap().path();
        if p.extension().is_some_and(|x| x == "service") {
            out.push((
                p.file_name().unwrap().to_string_lossy().into_owned(),
                std::fs::read_to_string(&p).unwrap(),
            ));
        }
    }
    assert!(out.len() >= 4, "units not found in {}", dir.display());
    out
}

/// Every call in `group`, its subgroups expanded, from `systemd-analyze`
/// where it is installed.
fn expand(group: &str, seen: &mut Vec<String>) -> Option<Vec<String>> {
    if seen.iter().any(|g| g == group) {
        return Some(Vec::new());
    }
    seen.push(group.to_owned());
    let out = Command::new("systemd-analyze")
        .args(["syscall-filter", group])
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    let mut calls = Vec::new();
    for w in String::from_utf8_lossy(&out.stdout).split_whitespace() {
        if w == group || w.starts_with('#') {
            continue;
        }
        if w.starts_with('@') {
            calls.extend(expand(w, seen)?);
        } else {
            calls.push(w.to_owned());
        }
    }
    Some(calls)
}

#[test]
fn unit_filters_allow_the_secret_memory_calls() {
    for (name, text) in units() {
        let filters: Vec<&str> = text
            .lines()
            .filter_map(|l| l.strip_prefix("SystemCallFilter="))
            .collect();
        if filters.is_empty() {
            continue;
        }
        assert!(
            filters.iter().all(|f| !f.starts_with('~')),
            "{name}: a deny-list filter needs its own check"
        );
        let allowed: Vec<&str> = filters.iter().flat_map(|f| f.split_whitespace()).collect();
        assert!(
            text.lines().any(|l| l == "SystemCallErrorNumber=EPERM"),
            "{name}: set SystemCallErrorNumber=EPERM so an unlisted call fails instead of killing"
        );
        let has_service = allowed.contains(&"@system-service");
        for (call, group) in NEEDED {
            let ok = allowed.contains(call)
                || group.is_some_and(|g| allowed.contains(&g) || has_service);
            assert!(ok, "{name}: SystemCallFilter does not allow {call}");
        }
        // Where systemd is installed, check the groups really hold the calls.
        if has_service && let Some(list) = expand("@system-service", &mut Vec::new()) {
            for (call, _) in NEEDED {
                assert!(
                    allowed.contains(call) || list.iter().any(|c| c == call),
                    "{name}: systemd's @system-service does not include {call}; name it"
                );
            }
        }
    }
}
