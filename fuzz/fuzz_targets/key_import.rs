//! Key files a user imports: OpenPGP secret keys and OpenSSH key files.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = vaultd::pgp::import(data, None, false);
    let _ = vaultd::pgp::import(data, Some("fuzz"), false);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = vaultd::ssh::import(text, None, false);
        let _ = vaultd::ssh::import(text, Some("fuzz"), false);
    }
});
