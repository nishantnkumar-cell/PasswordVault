//! Secure send (docs/design/secure-send.md): the pure payload code lives in
//! `vault-send` (so the recipient page can run the very same code as
//! WebAssembly); this module adds what needs `vault-core`'s random source and
//! word list: making a new send.

use zeroize::{Zeroize, Zeroizing};

use crate::Error;
use crate::generator;
use crate::rng::{self, SecureRandom};

pub use vault_send::{
    Argon, Content, Error as SendError, HEADER_LEN, HeaderInfo, ID_LEN, KEY_LEN, Keys, Kind,
    LABEL_KEY, LABEL_OPEN, Link, MAX_BLOB, MAX_BODY, NONCE_LEN, Opened, SALT_LEN, SealInput,
    Sealed, derive, header_info, open, open_hash_hex, open_with, seal,
};

/// How the passphrase is chosen.
pub enum Passphrase {
    /// No passphrase: the link alone opens the send.
    None,
    /// A four-word passphrase from the EFF list (about 52 bits).
    Generate,
    /// The sender's own.
    Given(Zeroizing<String>),
}

/// A new send, ready to upload. The link key is only in `link`; keep nothing
/// of it (docs/design/secure-send.md 4.1).
pub struct Created {
    /// The link to give the recipient.
    pub link: Link,
    /// The passphrase to give by another channel, if one is required.
    pub passphrase: Option<Zeroizing<String>>,
    /// The sealed payload to upload.
    pub blob: Vec<u8>,
    /// SHA-256 of the open token, hex: what the server keeps.
    pub open_hash: String,
}

fn map(e: vault_send::Error) -> Error {
    match e {
        vault_send::Error::BadParams => Error::KdfOutOfBounds,
        vault_send::Error::Kdf => Error::KdfOutOfMemory,
        _ => Error::Malformed,
    }
}

/// Make a send: random id, key, salt and nonce, optional passphrase, seal.
pub fn create(
    rng: &mut dyn SecureRandom,
    server: &str,
    content: Content<'_>,
    passphrase: Passphrase,
) -> Result<Created, Error> {
    let passphrase = match passphrase {
        Passphrase::None => None,
        Passphrase::Generate => Some(generator::generate_passphrase(
            rng,
            generator::wordlist(),
            4,
            "-",
        )?),
        Passphrase::Given(p) if p.is_empty() => return Err(Error::Malformed),
        Passphrase::Given(p) => Some(p),
    };
    let send_id = rng::array::<ID_LEN>(rng)?;
    let link_key = Zeroizing::new(rng::array::<KEY_LEN>(rng)?);
    let mut input = SealInput {
        send_id,
        link_key: *link_key,
        passphrase: passphrase.as_ref().map(|p| p.as_str()),
        salt: rng::array(rng)?,
        argon: Argon::DEFAULT,
        nonce: rng::array(rng)?,
        content,
    };
    let sealed = seal(&input);
    input.link_key.zeroize();
    let sealed = sealed.map_err(map)?;
    Ok(Created {
        link: Link {
            server: server.trim_end_matches('/').to_string(),
            send_id,
            link_key: *link_key,
            passphrase: passphrase.is_some(),
        },
        open_hash: open_hash_hex(&sealed.open_token),
        blob: sealed.blob,
        passphrase,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::TestRng;

    fn text(body: &[u8]) -> Content<'_> {
        Content {
            kind: Kind::Text,
            name: "",
            mime: "text/plain",
            body,
        }
    }

    #[test]
    fn create_and_open_with_generated_passphrase() {
        let mut rng = TestRng(5);
        let c = create(
            &mut rng,
            "https://s.example/",
            text(b"hi"),
            Passphrase::Generate,
        )
        .unwrap();
        let p = c.passphrase.as_ref().unwrap();
        assert_eq!(p.split('-').count(), 4);
        let l = Link::parse(&c.link.to_url()).unwrap();
        assert!(l.passphrase && l.server == "https://s.example");
        let o = open_with(&c.blob, &l.send_id, &l.link_key, Some(p)).unwrap();
        assert_eq!(o.body.as_slice(), b"hi");
        assert_eq!(c.open_hash.len(), 64);
    }

    #[test]
    fn create_without_passphrase_and_empty_given_is_refused() {
        let mut rng = TestRng(6);
        let c = create(&mut rng, "https://s.example", text(b"x"), Passphrase::None).unwrap();
        assert!(c.passphrase.is_none() && !c.link.passphrase);
        let e = create(
            &mut rng,
            "https://s.example",
            text(b"x"),
            Passphrase::Given(Zeroizing::new(String::new())),
        );
        assert_eq!(e.err(), Some(Error::Malformed));
    }

    /// The payload's commitment and AEAD are format.md 4.4 under the derived
    /// key: `crypto::open` (the vault's own routine) opens the ciphertext.
    #[test]
    fn payload_is_the_format_4_4_construction() {
        let mut rng = TestRng(11);
        let id = rng::array::<ID_LEN>(&mut rng).unwrap();
        let link_key = rng::array::<KEY_LEN>(&mut rng).unwrap();
        let nonce = rng::array::<NONCE_LEN>(&mut rng).unwrap();
        let s = seal(&SealInput {
            send_id: id,
            link_key,
            passphrase: None,
            salt: [0; SALT_LEN],
            argon: Argon::DEFAULT,
            nonce,
            content: text(b"compat"),
        })
        .unwrap();
        let mut ikm = [0u8; 64];
        ikm[..32].copy_from_slice(&link_key);
        let k = crate::crypto::hkdf(&ikm, Some(&id), &[LABEL_KEY]);
        let mut aad = s.blob[..HEADER_LEN].to_vec();
        aad.extend_from_slice(&id);
        let nonce: [u8; 24] = s.blob[40..64].try_into().unwrap();
        let commit: [u8; 32] = s.blob[64..96].try_into().unwrap();
        let pt = crate::crypto::open(&k, &nonce, &commit, &s.blob[HEADER_LEN..], &aad)
            .ok()
            .expect("opens under the format 4.4 construction");
        assert!(pt.len() >= 1024);
        // The open token is a different key from the content key.
        let t = crate::crypto::hkdf(&ikm, Some(&id), &[LABEL_OPEN]);
        assert_eq!(t.as_bytes(), &*s.open_token);
        assert_ne!(t.as_bytes(), k.as_bytes());
    }
}
