//! Passkey messages between the extension and `vaultd` (docs/passkeys.md).
//! Binary values travel as base64url text. The origin is added by the
//! extension's background script, which takes it from the browser.

use data_encoding::BASE64URL_NOPAD;
use serde::Deserialize;
use serde_json::{Value, json};
use vault_ipc::{PasskeyRefusal, Request, Response, UserVerification};

/// What a page asked of `navigator.credentials.create`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Create {
    rp_id: Option<String>,
    challenge: String,
    user_id: String,
    #[serde(default)]
    user_name: String,
    #[serde(default)]
    user_display_name: String,
    #[serde(default)]
    algorithms: Vec<i32>,
    #[serde(default)]
    exclude: Vec<String>,
    verification: Option<String>,
}

/// What a page asked of `navigator.credentials.get`.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Get {
    rp_id: Option<String>,
    challenge: String,
    #[serde(default)]
    allow: Vec<String>,
    verification: Option<String>,
}

fn bytes(text: &str) -> Result<Vec<u8>, String> {
    BASE64URL_NOPAD
        .decode(text.as_bytes())
        .map_err(|_| "bad passkey request".to_string())
}

fn list(texts: &[String]) -> Result<Vec<Vec<u8>>, String> {
    texts.iter().map(|t| bytes(t)).collect()
}

/// WebAuthn treats a missing or unknown value as "preferred".
fn verification(value: Option<&str>) -> UserVerification {
    match value {
        Some("required") => UserVerification::Required,
        Some("discouraged") => UserVerification::Discouraged,
        _ => UserVerification::Preferred,
    }
}

pub fn create(origin: String, o: Create) -> Result<Request, String> {
    Ok(Request::PasskeyCreate {
        origin,
        rp_id: o.rp_id,
        challenge: bytes(&o.challenge)?,
        user_handle: bytes(&o.user_id)?,
        user_name: o.user_name,
        user_display_name: o.user_display_name,
        algorithms: o.algorithms,
        exclude: list(&o.exclude)?,
        verification: verification(o.verification.as_deref()),
    })
}

pub fn get(origin: String, o: Get) -> Result<Request, String> {
    Ok(Request::PasskeyGet {
        origin,
        rp_id: o.rp_id,
        challenge: bytes(&o.challenge)?,
        allow: list(&o.allow)?,
        verification: verification(o.verification.as_deref()),
    })
}

/// The reply to the extension for a passkey response, if it is one.
pub fn reply(response: &Response) -> Option<Value> {
    let b = |v: &[u8]| BASE64URL_NOPAD.encode(v);
    Some(match response {
        Response::PasskeyMade {
            credential_id,
            client_data_json,
            authenticator_data,
            attestation_object,
            public_key,
            algorithm,
        } => json!({
            "ok": true,
            "credentialId": b(credential_id),
            "clientDataJSON": b(client_data_json),
            "authenticatorData": b(authenticator_data),
            "attestationObject": b(attestation_object),
            "publicKey": b(public_key),
            "algorithm": algorithm,
        }),
        Response::PasskeySigned {
            credential_id,
            client_data_json,
            authenticator_data,
            signature,
            user_handle,
        } => json!({
            "ok": true,
            "credentialId": b(credential_id),
            "clientDataJSON": b(client_data_json),
            "authenticatorData": b(authenticator_data),
            "signature": b(signature),
            "userHandle": b(user_handle),
        }),
        Response::PasskeyRefused(why) => json!({
            "ok": false,
            "refused": match why {
                PasskeyRefusal::NoPasskey => "noPasskey",
                PasskeyRefusal::AlreadySaved => "alreadySaved",
                PasskeyRefusal::Unsupported => "unsupported",
                PasskeyRefusal::Declined => "declined",
                PasskeyRefusal::Elsewhere => "elsewhere",
            },
        }),
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_decode_and_default_to_preferred() {
        let o: Get =
            serde_json::from_value(json!({ "challenge": "-_8", "allow": ["AQI"] })).unwrap();
        let Ok(Request::PasskeyGet {
            challenge,
            allow,
            verification,
            rp_id,
            ..
        }) = get("https://example.com".into(), o)
        else {
            panic!("expected PasskeyGet")
        };
        assert_eq!(challenge, [0xfb, 0xff]);
        assert_eq!(allow, [vec![1, 2]]);
        assert_eq!(verification, UserVerification::Preferred);
        assert!(rp_id.is_none());
        let bad: Get = serde_json::from_value(json!({ "challenge": "not base64!" })).unwrap();
        assert!(get("https://example.com".into(), bad).is_err());
    }

    #[test]
    fn refusals_are_named() {
        let r = reply(&Response::PasskeyRefused(PasskeyRefusal::Elsewhere)).unwrap();
        assert_eq!(r, json!({ "ok": false, "refused": "elsewhere" }));
        assert!(reply(&Response::Ok).is_none());
    }
}
