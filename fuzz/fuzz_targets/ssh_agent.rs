//! SSH agent protocol: message framing, session-bind, purpose text.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    vaultd::ssh::fuzz_parse(data);
});
