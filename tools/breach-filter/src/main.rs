//! `breach-filter --from DIR --date UNIX_SECONDS --out pwned.svf`
//!
//! Reads every file in DIR as Pwned Passwords lines (`SHA1HEX:COUNT`, the
//! `PwnedPasswordsDownloader` output, or `PREFIX` + `SUFFIX:COUNT` with
//! `--prefixed`) and writes the 8-bit binary fuse filter that `vaultd` reads
//! (docs/design/vault-health.md 3.2, 5). The build is deterministic: the same
//! download and `--date` always give the same bytes, so anyone can compare
//! their file with the published one by its SHA-256, and the header holds the
//! hash of the sorted key list. It needs about 8 bytes of memory per password
//! for the keys plus about 13 bytes per slot while peeling: plan for roughly
//! 30 GB for the full 1 billion list. Nothing here uses the network.

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::exit;

use vault_core::breach::key_of_sha1_hex;
use vault_core::fuse::build;

fn die(m: impl std::fmt::Display) -> ! {
    eprintln!("breach-filter: {m}");
    exit(1)
}

fn main() {
    let (mut from, mut out, mut date, mut prefixed) = (None, None, None, false);
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--from" => from = args.next().map(PathBuf::from),
            "--out" => out = args.next().map(PathBuf::from),
            "--date" => date = args.next().and_then(|d| d.parse::<u64>().ok()),
            "--prefixed" => prefixed = true,
            _ => die(format!("unknown argument {a}")),
        }
    }
    let (Some(from), Some(out), Some(date)) = (from, out, date) else {
        die("usage: breach-filter --from DIR --date UNIX_SECONDS --out FILE [--prefixed]");
    };
    let mut files: Vec<PathBuf> = fs::read_dir(&from)
        .unwrap_or_else(|e| die(format!("cannot read {}: {e}", from.display())))
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.is_file())
        .collect();
    files.sort();
    let mut keys: Vec<u64> = Vec::new();
    for p in &files {
        let name = p.file_stem().and_then(|s| s.to_str()).unwrap_or("");
        let f = fs::File::open(p).unwrap_or_else(|e| die(format!("{}: {e}", p.display())));
        for (n, line) in BufReader::new(f).lines().enumerate() {
            let line = line.unwrap_or_else(|e| die(format!("{}: {e}", p.display())));
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let hex = if prefixed {
                format!("{name}{line}")
            } else {
                line.to_owned()
            };
            match key_of_sha1_hex(&hex) {
                Some(k) => keys.push(k),
                None => die(format!("{}:{}: not a SHA-1 line", p.display(), n + 1)),
            }
        }
    }
    let bytes = build(&keys, date).unwrap_or_else(|e| die(e));
    fs::write(&out, &bytes).unwrap_or_else(|e| die(format!("{}: {e}", out.display())));
    eprintln!("{} keys, {} bytes", keys.len(), bytes.len());
}
