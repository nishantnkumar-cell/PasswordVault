//! Item and identity encodings read out of a vault, plus the small text
//! formats stored inside items (TOTP URIs, origins).
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = vault_core::item::ItemData::from_bytes(data);
    let _ = vault_core::identity::PublicIdentity::from_bytes(data);
    let _ = vault_core::ParkedKey::from_bytes(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let _ = vault_core::totp::TotpConfig::parse(text);
        let _ = vault_core::origin::Origin::parse(text);
        let _ = vault_core::release::parse_sums(text);
    }
});
