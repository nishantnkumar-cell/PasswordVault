//! Native messaging: the browser's length-prefixed framing and the JSON
//! requests (passkey create/get included) the extension sends.
#![no_main]
use libfuzzer_sys::fuzz_target;

#[allow(dead_code)]
#[path = "../../crates/vault-native-host/src/main.rs"]
mod host;

fuzz_target!(|data: &[u8]| {
    let mut input = data;
    while let Ok(Some(msg)) = host::read_message(&mut input) {
        if let Ok(req) = serde_json::from_slice::<host::HostRequest>(&msg) {
            let _ = host::handle(req, &mut |_| vault_ipc::Response::Error("fuzz".into()));
        }
    }
    // The same bytes as a bare JSON body, without the framing.
    if let Ok(req) = serde_json::from_slice::<host::HostRequest>(data) {
        let _ = host::handle(req, &mut |_| vault_ipc::Response::Error("fuzz".into()));
    }
});
