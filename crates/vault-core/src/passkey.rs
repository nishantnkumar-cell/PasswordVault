//! Passkeys: the authenticator side of WebAuthn (`docs/passkeys.md`).
//!
//! Pure functions: creating a credential, signing an assertion and deciding
//! which relying party a web page may speak for. Asking the user, finding
//! credentials and storing them belong to the caller.
//!
//! Only what a synced passkey needs is implemented: ES256, attestation
//! `none`, a signature counter that stays at zero (copies on several devices
//! cannot keep one). The PRF extension is answered ([`Passkey::prf`]);
//! other extensions are not.

use core::fmt;

use data_encoding::BASE64URL_NOPAD;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{DerSignature, SigningKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::crypto;
use crate::origin::Origin;
use crate::{Error, SecureRandom};

/// COSE algorithm number of ES256, the only one supported.
pub const ALG_ES256: i32 = -7;
/// Length of the credential IDs made here.
pub const CREDENTIAL_ID_LEN: usize = 32;
/// Longest user handle WebAuthn allows.
pub const MAX_USER_HANDLE_LEN: usize = 64;

const FLAG_USER_PRESENT: u8 = 0x01;
const FLAG_USER_VERIFIED: u8 = 0x04;
const FLAG_BACKUP_ELIGIBLE: u8 = 0x08;
const FLAG_BACKED_UP: u8 = 0x10;
const FLAG_ATTESTED_DATA: u8 = 0x40;

/// DER header of a `SubjectPublicKeyInfo` holding an uncompressed P-256
/// point; the 65-byte point follows.
const SPKI_P256: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// Why a passkey request was refused.
#[derive(Debug, PartialEq, Eq)]
pub enum PasskeyError {
    /// The page is not one that may use passkeys (not `https`).
    InsecureOrigin,
    /// The page asked for a relying party that is not its own.
    WrongRelyingParty,
    /// The user handle is empty or longer than 64 bytes.
    BadUserHandle,
    /// The stored private key is not a P-256 key.
    BadKey,
    /// An imported key is not an ES256 (P-256) key in PKCS#8 form.
    UnsupportedKey,
    /// The random number generator failed.
    Rng,
}

impl fmt::Display for PasskeyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            PasskeyError::InsecureOrigin => "passkeys work only on secure (https) pages",
            PasskeyError::WrongRelyingParty => "this page may not use passkeys for that website",
            PasskeyError::BadUserHandle => "the website sent an invalid account identifier",
            PasskeyError::BadKey => "the stored passkey is damaged",
            PasskeyError::UnsupportedKey => {
                "that passkey uses a kind of key Secret Vault does not keep"
            }
            PasskeyError::Rng => "could not get random numbers",
        })
    }
}

impl std::error::Error for PasskeyError {}

impl From<Error> for PasskeyError {
    fn from(_: Error) -> Self {
        PasskeyError::Rng
    }
}

/// One stored credential. The private key is inside; the vault's own
/// encryption protects it. Wiped on drop.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct Passkey {
    /// The website it belongs to (the relying party ID, such as
    /// `example.com`).
    pub rp_id: String,
    /// Random identifier the website uses to ask for this credential.
    pub credential_id: Vec<u8>,
    /// The website's identifier for the account.
    pub user_handle: Vec<u8>,
    /// The account's display name, as the website gave it.
    pub user_display_name: String,
    /// The P-256 private scalar, 32 bytes.
    private_key: Vec<u8>,
}

/// A new credential and what the website is told about it.
pub struct Registration {
    /// To be stored in the vault before the website is answered.
    pub passkey: Passkey,
    /// `authenticatorData`, including the attested credential.
    pub authenticator_data: Vec<u8>,
    /// CBOR `attestationObject` with format `none`.
    pub attestation_object: Vec<u8>,
    /// The public key as DER `SubjectPublicKeyInfo`.
    pub public_key: Vec<u8>,
}

/// A signed answer to a website's sign-in challenge.
pub struct Assertion {
    /// `authenticatorData`.
    pub authenticator_data: Vec<u8>,
    /// DER ECDSA signature over `authenticatorData || clientDataHash`.
    pub signature: Vec<u8>,
}

/// The relying party ID a page may use: the one it asked for if that is its
/// own host or a parent domain below the public suffix, otherwise an error.
/// Without a request it is the page's host.
///
/// `origin` must come from the browser, never from page content.
pub fn relying_party(origin: &str, requested: Option<&str>) -> Result<String, PasskeyError> {
    let page = Origin::parse(origin).ok_or(PasskeyError::InsecureOrigin)?;
    let local = page.host == "localhost";
    if page.scheme != "https" && !local {
        return Err(PasskeyError::InsecureOrigin);
    }
    // IP addresses are never relying parties.
    if !local && page.registrable_domain().is_none() {
        return Err(PasskeyError::WrongRelyingParty);
    }
    let rp = requested.unwrap_or(&page.host);
    if rp == page.host {
        return Ok(rp.to_owned());
    }
    let parent = page
        .host
        .strip_suffix(rp)
        .is_some_and(|rest| rest.ends_with('.'));
    // `registrable_domain` of the page is the shortest allowed parent:
    // anything shorter is a public suffix, shared by unrelated sites.
    let long_enough = page
        .registrable_domain()
        .is_some_and(|d| rp.len() >= d.len());
    if parent && long_enough {
        Ok(rp.to_owned())
    } else {
        Err(PasskeyError::WrongRelyingParty)
    }
}

/// `clientDataJSON` for a request made on a web page, in the serialization
/// WebAuthn prescribes. `origin` is re-serialized from its parsed form.
/// Cross-origin frames are not supported, so `crossOrigin` is always false.
pub fn client_data_json(
    create: bool,
    challenge: &[u8],
    origin: &str,
) -> Result<Vec<u8>, PasskeyError> {
    let o = Origin::parse(origin).ok_or(PasskeyError::InsecureOrigin)?;
    let default_port = if o.scheme == "https" { 443 } else { 80 };
    let port = if o.port == default_port {
        String::new()
    } else {
        format!(":{}", o.port)
    };
    let kind = if create { "create" } else { "get" };
    // The challenge is base64url and a parsed host cannot hold quotes,
    // backslashes or control characters, so nothing needs escaping.
    Ok(format!(
        r#"{{"type":"webauthn.{kind}","challenge":"{}","origin":"{}://{}{port}","crossOrigin":false}}"#,
        BASE64URL_NOPAD.encode(challenge),
        o.scheme,
        o.host,
    )
    .into_bytes())
}

/// Make a new ES256 credential. `rp_id` must already have passed
/// [`relying_party`] (or come from the operating system's passkey API).
/// `user_verified` says whether the user just proved who they are (password
/// or biometric), not merely clicked.
pub fn create(
    rng: &mut dyn SecureRandom,
    rp_id: &str,
    user_handle: &[u8],
    user_display_name: &str,
    user_verified: bool,
) -> Result<Registration, PasskeyError> {
    if user_handle.is_empty() || user_handle.len() > MAX_USER_HANDLE_LEN {
        return Err(PasskeyError::BadUserHandle);
    }
    let mut credential_id = vec![0; CREDENTIAL_ID_LEN];
    rng.fill(&mut credential_id)?;
    let mut scalar = Zeroizing::new([0u8; 32]);
    // A random 32-byte string is outside the curve order about once in 2^32.
    let key = (0..8)
        .find_map(|_| {
            rng.fill(&mut scalar[..]).ok()?;
            SigningKey::from_slice(&scalar[..]).ok()
        })
        .ok_or(PasskeyError::Rng)?;
    let passkey = Passkey {
        rp_id: rp_id.to_owned(),
        credential_id,
        user_handle: user_handle.to_vec(),
        user_display_name: user_display_name.to_owned(),
        private_key: scalar.to_vec(),
    };

    let point = key.verifying_key().to_sec1_point(false);
    let point = point.as_bytes();
    let (x, y) = point[1..].split_at(32);

    let mut data = header(rp_id, user_verified, FLAG_ATTESTED_DATA);
    data.extend_from_slice(&[0; 16]); // AAGUID: none, as attestation is `none`.
    data.extend_from_slice(&(CREDENTIAL_ID_LEN as u16).to_be_bytes());
    data.extend_from_slice(&passkey.credential_id);
    // COSE_Key: {1: 2 (EC2), 3: -7 (ES256), -1: 1 (P-256), -2: x, -3: y}.
    data.extend_from_slice(&[0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]);
    data.extend_from_slice(x);
    data.extend_from_slice(&[0x22, 0x58, 0x20]);
    data.extend_from_slice(y);

    // {"fmt": "none", "attStmt": {}, "authData": bytes}
    let mut attestation = b"\xa3\x63fmt\x64none\x67attStmt\xa0\x68authData".to_vec();
    // The data is 164 bytes, so a one-byte CBOR length is enough.
    attestation.extend_from_slice(&[0x58, data.len() as u8]);
    attestation.extend_from_slice(&data);

    let mut public_key = SPKI_P256.to_vec();
    public_key.extend_from_slice(point);

    Ok(Registration {
        passkey,
        authenticator_data: data,
        attestation_object: attestation,
        public_key,
    })
}

impl Passkey {
    /// Sign a sign-in challenge. The caller has already checked that the
    /// request's relying party is [`Passkey::rp_id`] and asked the user.
    pub fn assert(
        &self,
        client_data_hash: &[u8; 32],
        user_verified: bool,
    ) -> Result<Assertion, PasskeyError> {
        let key = SigningKey::from_slice(&self.private_key).map_err(|_| PasskeyError::BadKey)?;
        let authenticator_data = header(&self.rp_id, user_verified, 0);
        let mut message = authenticator_data.clone();
        message.extend_from_slice(client_data_hash);
        let signature: DerSignature = key.sign(&message);
        Ok(Assertion {
            authenticator_data,
            signature: signature.as_bytes().to_vec(),
        })
    }
}

/// PKCS#8 `PrivateKeyInfo` for a P-256 key with its public key, up to the
/// 32-byte scalar (RFC 5958 and RFC 5915; 36 bytes).
const PKCS8_P256_HEAD: [u8; 36] = [
    0x30, 0x81, 0x87, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02,
    0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x6d, 0x30, 0x6b, 0x02,
    0x01, 0x01, 0x04, 0x20,
];
/// The same without the public key (some programs leave it out; 35 bytes).
const PKCS8_P256_SHORT_HEAD: [u8; 35] = [
    0x30, 0x41, 0x02, 0x01, 0x00, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01,
    0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x04, 0x27, 0x30, 0x25, 0x02, 0x01,
    0x01, 0x04, 0x20,
];
/// Before the public key: `[1] { BIT STRING }`.
const PKCS8_PUBLIC_HEAD: [u8; 5] = [0xa1, 0x44, 0x03, 0x42, 0x00];

impl Passkey {
    /// The PRF extension (WebAuthn level 3): a 32-byte secret that is the
    /// same for the same `salt` on every device that holds this passkey, and
    /// unrelated for any other salt or passkey. The salt is processed as the
    /// specification says (`SHA-256("WebAuthn PRF" || 0x00 || salt)`); the
    /// per-credential secret is derived with HKDF-SHA256 from the private key,
    /// which syncs with the passkey, so the vault format does not change.
    pub fn prf(&self, salt: &[u8]) -> Zeroizing<[u8; 32]> {
        let cred_random = crypto::hkdf(
            &self.private_key,
            None,
            &[b"secret-vault/passkey/prf/v1/credRandom"],
        );
        let mut input = Sha256::new();
        input.update(b"WebAuthn PRF\0");
        input.update(salt);
        Zeroizing::new(crypto::hmac(&cred_random, &[&input.finalize()]))
    }

    /// The private key as PKCS#8 DER (with its public key), the form the
    /// Credential Exchange Format carries. Wiped when dropped.
    pub fn private_key_pkcs8(&self) -> Result<Zeroizing<Vec<u8>>, PasskeyError> {
        let key = SigningKey::from_slice(&self.private_key).map_err(|_| PasskeyError::BadKey)?;
        let point = key.verifying_key().to_sec1_point(false);
        let mut out = Zeroizing::new(PKCS8_P256_HEAD.to_vec());
        out.extend_from_slice(&self.private_key);
        out.extend_from_slice(&PKCS8_PUBLIC_HEAD);
        out.extend_from_slice(point.as_bytes());
        Ok(out)
    }

    /// A passkey from another password manager: its key as PKCS#8 DER. Only
    /// P-256 keys are accepted; when the encoding carries a public key it must
    /// belong to the private one.
    pub fn from_pkcs8(
        rp_id: &str,
        credential_id: &[u8],
        user_handle: &[u8],
        user_display_name: &str,
        pkcs8: &[u8],
    ) -> Result<Passkey, PasskeyError> {
        if user_handle.is_empty() || user_handle.len() > MAX_USER_HANDLE_LEN {
            return Err(PasskeyError::BadUserHandle);
        }
        if credential_id.is_empty() || credential_id.len() > 1023 {
            return Err(PasskeyError::UnsupportedKey);
        }
        let (scalar, public) = if let Some(rest) = pkcs8.strip_prefix(&PKCS8_P256_HEAD[..]) {
            let (scalar, tail) = rest
                .split_at_checked(32)
                .ok_or(PasskeyError::UnsupportedKey)?;
            let public = tail
                .strip_prefix(&PKCS8_PUBLIC_HEAD[..])
                .ok_or(PasskeyError::UnsupportedKey)?;
            (scalar, Some(public))
        } else if let Some(rest) = pkcs8.strip_prefix(&PKCS8_P256_SHORT_HEAD[..]) {
            if rest.len() != 32 {
                return Err(PasskeyError::UnsupportedKey);
            }
            (rest, None)
        } else {
            return Err(PasskeyError::UnsupportedKey);
        };
        let key = SigningKey::from_slice(scalar).map_err(|_| PasskeyError::UnsupportedKey)?;
        if let Some(public) = public
            && key.verifying_key().to_sec1_point(false).as_bytes() != public
        {
            return Err(PasskeyError::UnsupportedKey);
        }
        Ok(Passkey {
            rp_id: rp_id.to_owned(),
            credential_id: credential_id.to_vec(),
            user_handle: user_handle.to_vec(),
            user_display_name: user_display_name.to_owned(),
            private_key: scalar.to_vec(),
        })
    }
}

/// `rpIdHash || flags || signCount`. Every passkey here can sync, so it is
/// always reported as backed up.
fn header(rp_id: &str, user_verified: bool, extra: u8) -> Vec<u8> {
    let mut flags = FLAG_USER_PRESENT | FLAG_BACKUP_ELIGIBLE | FLAG_BACKED_UP | extra;
    if user_verified {
        flags |= FLAG_USER_VERIFIED;
    }
    let mut out = Sha256::digest(rp_id.as_bytes()).to_vec();
    out.push(flags);
    out.extend_from_slice(&0u32.to_be_bytes());
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::OsRandom;
    use p256::ecdsa::VerifyingKey;
    use p256::ecdsa::signature::Verifier;

    fn registration() -> Registration {
        create(&mut OsRandom, "example.com", b"user-1", "Alex", true).unwrap()
    }

    #[test]
    fn a_page_may_use_only_its_own_relying_party() {
        let ok = |origin, rp, want: &str| {
            assert_eq!(relying_party(origin, rp).as_deref(), Ok(want), "{origin}")
        };
        ok("https://example.com", None, "example.com");
        ok("https://login.example.com", None, "login.example.com");
        ok(
            "https://login.example.com",
            Some("example.com"),
            "example.com",
        );
        ok(
            "https://a.b.example.co.uk:8443",
            Some("b.example.co.uk"),
            "b.example.co.uk",
        );
        ok("https://alex.github.io", None, "alex.github.io");
        ok("http://localhost:3000", None, "localhost");

        for (origin, rp) in [
            // Another site, a child, a look-alike and a string suffix.
            ("https://example.com", "example.org"),
            ("https://example.com", "login.example.com"),
            ("https://badexample.com", "example.com"),
            ("https://example.com.evil.test", "example.com"),
            // Public suffixes, including private ones, are shared by strangers.
            ("https://example.com", "com"),
            ("https://example.co.uk", "co.uk"),
            ("https://alex.github.io", "github.io"),
            // Not in the normalized form the vault stores.
            ("https://example.com", "Example.com"),
            ("https://example.com", "example.com."),
            ("https://example.com", ""),
            // Addresses are not relying parties.
            ("https://192.0.2.1", "192.0.2.1"),
            ("https://192.0.2.1", "2.1"),
            ("https://[::1]", "[::1]"),
        ] {
            assert_eq!(
                relying_party(origin, Some(rp)),
                Err(PasskeyError::WrongRelyingParty),
                "{origin} asking for {rp}"
            );
        }
        for origin in ["http://example.com", "file:///x", "null", ""] {
            assert_eq!(
                relying_party(origin, None),
                Err(PasskeyError::InsecureOrigin),
                "{origin}"
            );
        }
    }

    #[test]
    fn client_data_is_serialized_as_webauthn_prescribes() {
        let json = client_data_json(false, &[0xfb, 0xff], "HTTPS://Example.COM:443/path").unwrap();
        assert_eq!(
            String::from_utf8(json).unwrap(),
            r#"{"type":"webauthn.get","challenge":"-_8","origin":"https://example.com","crossOrigin":false}"#
        );
        let json = client_data_json(true, b"", "https://example.com:8443").unwrap();
        assert!(String::from_utf8(json).unwrap().contains(
            r#""type":"webauthn.create","challenge":"","origin":"https://example.com:8443""#
        ));
    }

    #[test]
    fn registration_describes_the_new_credential() {
        let r = registration();
        let d = &r.authenticator_data;
        assert_eq!(d.len(), 32 + 1 + 4 + 16 + 2 + 32 + 77);
        assert_eq!(d[..32], Sha256::digest(b"example.com")[..]);
        // Present, verified, backup eligible, backed up, attested data.
        assert_eq!(d[32], 0x5d);
        assert_eq!(d[33..37], [0; 4]);
        assert_eq!(d[53..55], [0, 32]);
        assert_eq!(d[55..87], r.passkey.credential_id[..]);
        // The public key in the COSE and DER forms is the same point.
        let point = &r.public_key[SPKI_P256.len()..];
        assert_eq!((point.len(), point[0]), (65, 4));
        assert_eq!(d[97..129], point[1..33]);
        assert_eq!(d[132..164], point[33..]);
        // The attestation object ends with exactly this data.
        let a = &r.attestation_object;
        assert_eq!(
            a[a.len() - d.len() - 2..a.len() - d.len()],
            [0x58, d.len() as u8]
        );
        assert_eq!(a[a.len() - d.len()..], d[..]);

        let other = registration();
        assert_ne!(other.passkey.credential_id, r.passkey.credential_id);
        assert_ne!(other.public_key, r.public_key);
    }

    #[test]
    fn an_assertion_verifies_with_the_registered_public_key() {
        let r = registration();
        let hash: [u8; 32] = Sha256::digest(b"client data").into();
        // As stored in a vault and read back.
        let stored = postcard::to_allocvec(&r.passkey).unwrap();
        let key: Passkey = postcard::from_bytes(&stored).unwrap();
        let a = key.assert(&hash, false).unwrap();
        // Present and backed up, but not verified; no credential data.
        assert_eq!(a.authenticator_data.len(), 37);
        assert_eq!(a.authenticator_data[32], 0x19);

        let public = VerifyingKey::from_sec1_bytes(&r.public_key[SPKI_P256.len()..]).unwrap();
        let signature = DerSignature::from_bytes(&a.signature).unwrap();
        let mut signed = a.authenticator_data.clone();
        signed.extend_from_slice(&hash);
        public.verify(&signed, &signature).unwrap();
        signed[0] ^= 1;
        assert!(public.verify(&signed, &signature).is_err());
    }

    #[test]
    fn invalid_input_is_refused() {
        for handle in [&[][..], &[0; 65]] {
            assert_eq!(
                create(&mut OsRandom, "example.com", handle, "", true).err(),
                Some(PasskeyError::BadUserHandle)
            );
        }
        let mut key = registration().passkey;
        key.private_key = vec![0; 32];
        assert_eq!(key.assert(&[0; 32], true).err(), Some(PasskeyError::BadKey));
    }

    #[test]
    fn prf_is_stable_and_separated() {
        let a = registration().passkey;
        let b = registration().passkey;
        let (mut salt, mut other) = ([0; 32], [0; 32]);
        crate::SecureRandom::fill(&mut OsRandom, &mut salt).unwrap();
        crate::SecureRandom::fill(&mut OsRandom, &mut other).unwrap();
        assert_eq!(*a.prf(&salt), *a.prf(&salt));
        assert_ne!(*a.prf(&salt), *a.prf(&other));
        assert_ne!(*a.prf(&salt), *b.prf(&salt));
        // Not the private key, and not the plain hash of the salt.
        assert_ne!(&a.prf(b"")[..], &a.private_key[..]);
        assert_ne!(&a.prf(&salt)[..], &Sha256::digest(&salt)[..]);
    }

    #[test]
    fn pkcs8_round_trips_and_checks_the_public_key() {
        let a = registration().passkey;
        let der = a.private_key_pkcs8().unwrap();
        assert_eq!(der.len(), 138);
        let b =
            Passkey::from_pkcs8(&a.rp_id, &a.credential_id, &a.user_handle, "Alex", &der).unwrap();
        assert_eq!(b.private_key, a.private_key);
        // The same key signs the same way.
        let hash = [7u8; 32];
        assert_eq!(
            a.assert(&hash, true).unwrap().authenticator_data,
            b.assert(&hash, true).unwrap().authenticator_data
        );
        // A public key that is not this key's is refused.
        let mut bad = der.to_vec();
        let n = bad.len();
        bad[n - 1] ^= 1;
        assert_eq!(
            Passkey::from_pkcs8("example.com", b"id", b"u", "A", &bad).err(),
            Some(PasskeyError::UnsupportedKey)
        );
        // A key without a public key is accepted.
        let mut short = PKCS8_P256_SHORT_HEAD.to_vec();
        short.extend_from_slice(&a.private_key);
        assert!(Passkey::from_pkcs8("example.com", b"id", b"u", "A", &short).is_ok());
        // Other keys are not.
        assert!(
            Passkey::from_pkcs8(
                "example.com",
                b"id",
                b"u",
                "A",
                &[0x30, 0x03, 0x02, 0x01, 0x00]
            )
            .is_err()
        );
        assert!(Passkey::from_pkcs8("example.com", b"id", b"", "A", &der).is_err());
    }
}
