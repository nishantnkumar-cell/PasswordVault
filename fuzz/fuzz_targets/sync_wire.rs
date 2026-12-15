//! What the sync client reads from the network or from a pasted link: join
//! links, the server's JSON answers, its certificate authority.
#![no_main]
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = serde_json::from_slice::<vault_cloud::ServerInfo>(data);
    let _ = serde_json::from_slice::<vault_cloud::DeviceInfo>(data);
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(link) = vault_cloud::JoinLink::parse(text) {
            // A link that parses must survive its own round trip.
            let again = vault_cloud::JoinLink::parse(&link.to_link()).expect("round trip");
            assert!(again == link);
        }
        let _ = vault_cloud::OwnCa::from_pem(text);
        let _ = vault_cloud::is_server_address(text);
    }
});
