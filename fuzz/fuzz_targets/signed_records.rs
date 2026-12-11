//! Signed records a device reads from the synced vault or its sync folder:
//! activity log segments (system records), panic signals, locked-time
//! notes. None may panic, and a segment that decodes must encode back to
//! the same bytes.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = vault_core::actlog::LogSegment::from_record(data) {
        assert_eq!(s.to_record().unwrap(), data);
    }
    let _ = vault_core::signal::parse(data);
    let _ = vault_core::signal::Panic::decode(data);
    let _ = vault_core::signal::RevocationNotice::decode(data);
});
