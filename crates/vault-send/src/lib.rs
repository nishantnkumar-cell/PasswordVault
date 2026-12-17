//! Secure send (docs/design/secure-send.md): the link, the sealed payload and
//! the keys. Pure functions with every random value passed in, so the same
//! code runs natively (`vault send`) and as WebAssembly on the recipient page
//! (`crates/vault-send-wasm`). Labels are listed in docs/format.md section 8.
//!
//! The commitment construction is the one of docs/format.md 4.4
//! (`vault/enc/v1`, `vault/commit/v1`); `vault-core` has a test that a
//! payload opens with its own `crypto::open`.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use data_encoding::BASE64URL_NOPAD;
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use unicode_normalization::UnicodeNormalization;
use zeroize::{Zeroize, Zeroizing};

/// First 8 bytes of every sealed payload.
pub const MAGIC: [u8; 8] = *b"VSEND\0\0\x01";
/// HKDF label of the content key.
pub const LABEL_KEY: &[u8] = b"vault/send-key/v1";
/// HKDF label of the open token.
pub const LABEL_OPEN: &[u8] = b"vault/send-open/v1";
/// Bytes before the ciphertext: the associated data (with the send id).
pub const HEADER_LEN: usize = 96;
/// Largest file or text body (decision 8 of docs/design/README.md).
pub const MAX_BODY: usize = 1024 * 1024;
/// Largest name and MIME type.
pub const MAX_NAME: usize = 255;
/// Largest MIME type.
pub const MAX_MIME: usize = 127;
/// Largest padded plaintext: a full body plus its framing.
pub const MAX_PADDED: usize = MAX_BODY + 1024;
/// Largest sealed payload the server accepts (1 MiB + 4 KiB).
pub const MAX_BLOB: usize = MAX_BODY + 4096;
/// Smallest sealed payload: the header and an AEAD tag.
pub const MIN_BLOB: usize = HEADER_LEN + 16;
/// Length of a send id in bytes.
pub const ID_LEN: usize = 16;
/// Length of the link key in bytes.
pub const KEY_LEN: usize = 32;
/// Length of the Argon2 salt in bytes.
pub const SALT_LEN: usize = 16;
/// Length of the XChaCha20 nonce.
pub const NONCE_LEN: usize = 24;
/// Padding unit of text payloads.
pub const PAD_TEXT: usize = 1024;
/// Padding unit of file payloads.
pub const PAD_FILE: usize = 64 * 1024;

/// What went wrong.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Not a payload or link of this format.
    Malformed,
    /// Content over the limits (1 MiB body, 255-byte name).
    TooLarge,
    /// Argon2id parameters outside the bounds of section 3.
    BadParams,
    /// Passphrase missing where required, or given where none is set.
    Passphrase,
    /// The commitment does not match: wrong link key or passphrase.
    WrongKey,
    /// The key is right but the ciphertext or header was altered.
    Corrupt,
    /// Argon2id could not run (memory).
    Kdf,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Error::Malformed => "not a secure send payload or link",
            Error::TooLarge => "content too large",
            Error::BadParams => "Argon2id parameters out of bounds",
            Error::Passphrase => "passphrase missing or not expected",
            Error::WrongKey => "wrong link or passphrase",
            Error::Corrupt => "payload damaged",
            Error::Kdf => "key stretching failed",
        })
    }
}

impl std::error::Error for Error {}

/// Argon2id cost of a send (section 3 of the design).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Argon {
    /// Memory in KiB: 65 536 to 262 144.
    pub m_kib: u32,
    /// Passes: 1 to 10.
    pub t: u32,
    /// Lanes: 1 to 4.
    pub p: u32,
}

impl Argon {
    /// What new sends use: the format minimum, so a phone browser can run it.
    pub const DEFAULT: Argon = Argon {
        m_kib: 65_536,
        t: 3,
        p: 1,
    };

    /// The bounds the recipient page enforces before running anything.
    pub fn check(&self) -> Result<(), Error> {
        if (65_536..=262_144).contains(&self.m_kib)
            && (1..=10).contains(&self.t)
            && (1..=4).contains(&self.p)
        {
            Ok(())
        } else {
            Err(Error::BadParams)
        }
    }
}

/// Plaintext kind.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Kind {
    /// Shown on the page.
    Text,
    /// Offered as a download.
    File,
}

#[derive(Serialize, Deserialize)]
struct Wire {
    kind: Kind,
    name: String,
    mime: String,
    body: Vec<u8>,
}

/// What is sent.
pub struct Content<'a> {
    /// Text or file.
    pub kind: Kind,
    /// File name (empty for text), at most 255 bytes.
    pub name: &'a str,
    /// MIME type, at most 127 bytes.
    pub mime: &'a str,
    /// The bytes, at most 1 MiB.
    pub body: &'a [u8],
}

/// What the recipient gets. The body is wiped on drop.
pub struct Opened {
    /// Text or file.
    pub kind: Kind,
    /// File name.
    pub name: String,
    /// MIME type.
    pub mime: String,
    /// The bytes.
    pub body: Zeroizing<Vec<u8>>,
}

/// The two keys derived from the link key (and passphrase).
pub struct Keys {
    key: Zeroizing<[u8; 32]>,
    open_token: Zeroizing<[u8; 32]>,
}

impl Keys {
    /// The proof the server compares against its stored hash.
    pub fn open_token(&self) -> &[u8; 32] {
        &self.open_token
    }

    /// The proof as sent in the open request.
    pub fn proof(&self) -> String {
        BASE64URL_NOPAD.encode(&*self.open_token)
    }
}

fn hkdf32(ikm: &[u8], salt: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(salt), ikm)
        .expand(info, &mut *out)
        .expect("32 bytes is a valid HKDF-SHA256 length");
    out
}

fn hmac32(key: &[u8; 32], msg: &[u8]) -> [u8; 32] {
    let mut mac = <Hmac<Sha256>>::new_from_slice(key).expect("any key length");
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

/// The passphrase stretch (Argon2id over the NFC form), or 32 zero bytes
/// without a passphrase.
fn pp_key(
    passphrase: Option<(&str, &[u8; SALT_LEN], Argon)>,
) -> Result<Zeroizing<[u8; 32]>, Error> {
    let mut out = Zeroizing::new([0u8; 32]);
    let Some((pass, salt, cost)) = passphrase else {
        return Ok(out);
    };
    cost.check()?;
    let mut nfc = Zeroizing::new(pass.nfc().collect::<String>());
    let params = Params::new(cost.m_kib, cost.t, cost.p, Some(32)).map_err(|_| Error::BadParams)?;
    let r = Argon2::new(Algorithm::Argon2id, Version::V0x13, params).hash_password_into(
        nfc.as_bytes(),
        salt,
        &mut *out,
    );
    nfc.zeroize();
    r.map_err(|_| Error::Kdf)?;
    Ok(out)
}

/// Derive the content key and the open token (section 3 of the design).
pub fn derive(
    link_key: &[u8; KEY_LEN],
    send_id: &[u8; ID_LEN],
    passphrase: Option<(&str, &[u8; SALT_LEN], Argon)>,
) -> Result<Keys, Error> {
    let pp = pp_key(passphrase)?;
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(link_key);
    ikm[32..].copy_from_slice(&*pp);
    Ok(Keys {
        key: hkdf32(&*ikm, send_id, LABEL_KEY),
        open_token: hkdf32(&*ikm, send_id, LABEL_OPEN),
    })
}

/// What the server stores to check a proof: SHA-256 of the open token, hex.
pub fn open_hash_hex(open_token: &[u8; 32]) -> String {
    let d = Sha256::digest(open_token);
    d.iter().map(|b| format!("{b:02x}")).collect()
}

fn enc_commit(key: &[u8; 32]) -> (Zeroizing<[u8; 32]>, Zeroizing<[u8; 32]>) {
    let h = Hkdf::<Sha256>::new(None, key);
    let mut e = Zeroizing::new([0u8; 32]);
    let mut c = Zeroizing::new([0u8; 32]);
    h.expand(b"vault/enc/v1", &mut *e).expect("32");
    h.expand(b"vault/commit/v1", &mut *c).expect("32");
    (e, c)
}

fn pad_to(len: usize, unit: usize) -> usize {
    (len.div_ceil(unit) * unit).clamp(unit.min(MAX_PADDED), MAX_PADDED)
}

fn encode_plain(c: &Content<'_>) -> Result<Zeroizing<Vec<u8>>, Error> {
    if c.body.len() > MAX_BODY || c.name.len() > MAX_NAME || c.mime.len() > MAX_MIME {
        return Err(Error::TooLarge);
    }
    let wire = Wire {
        kind: c.kind,
        name: c.name.into(),
        mime: c.mime.into(),
        body: c.body.to_vec(),
    };
    let mut pc = Zeroizing::new(postcard::to_allocvec(&wire).map_err(|_| Error::Malformed)?);
    let unit = if c.kind == Kind::File {
        PAD_FILE
    } else {
        PAD_TEXT
    };
    let total = pad_to(4 + pc.len(), unit);
    let mut out = Zeroizing::new(Vec::with_capacity(total));
    out.extend_from_slice(&(pc.len() as u32).to_le_bytes());
    out.extend_from_slice(&pc);
    out.resize(total, 0);
    pc.zeroize();
    // `wire.body` is a copy of the secret; drop it wiped.
    let mut wire = wire;
    wire.body.zeroize();
    Ok(out)
}

fn decode_plain(p: &[u8]) -> Result<Opened, Error> {
    let (len, rest) = p.split_first_chunk::<4>().ok_or(Error::Corrupt)?;
    let len = u32::from_le_bytes(*len) as usize;
    if len > rest.len() || rest[len..].iter().any(|&b| b != 0) {
        return Err(Error::Corrupt);
    }
    let (wire, tail): (Wire, &[u8]) =
        postcard::take_from_bytes(&rest[..len]).map_err(|_| Error::Corrupt)?;
    if !tail.is_empty()
        || wire.body.len() > MAX_BODY
        || wire.name.len() > MAX_NAME
        || wire.mime.len() > MAX_MIME
    {
        return Err(Error::Corrupt);
    }
    Ok(Opened {
        kind: wire.kind,
        name: wire.name,
        mime: wire.mime,
        body: Zeroizing::new(wire.body),
    })
}

/// Everything [`seal`] needs; the random values are the caller's.
pub struct SealInput<'a> {
    /// 16 random bytes; part of the link and bound into every key and the AAD.
    pub send_id: [u8; ID_LEN],
    /// 32 random bytes; carried in the link's fragment.
    pub link_key: [u8; KEY_LEN],
    /// The passphrase, if one is required.
    pub passphrase: Option<&'a str>,
    /// Random Argon2 salt (ignored without a passphrase: written as zeros).
    pub salt: [u8; SALT_LEN],
    /// Argon2id cost (ignored without a passphrase: written as zeros).
    pub argon: Argon,
    /// Random AEAD nonce.
    pub nonce: [u8; NONCE_LEN],
    /// What to send.
    pub content: Content<'a>,
}

/// A sealed payload and the open token whose hash the server stores.
pub struct Sealed {
    /// The payload (section 2.3).
    pub blob: Vec<u8>,
    /// The proof the recipient will present.
    pub open_token: Zeroizing<[u8; 32]>,
}

/// Seal `input` (section 2.3 of the design).
pub fn seal(input: &SealInput<'_>) -> Result<Sealed, Error> {
    let (salt, argon) = match input.passphrase {
        Some(_) => (input.salt, input.argon),
        None => (
            [0; SALT_LEN],
            Argon {
                m_kib: 0,
                t: 0,
                p: 0,
            },
        ),
    };
    let keys = derive(
        &input.link_key,
        &input.send_id,
        input.passphrase.map(|p| (p, &salt, argon)),
    )?;
    let plain = encode_plain(&input.content)?;
    let (e, c) = enc_commit(&keys.key);
    let commit = hmac32(&c, &input.nonce);

    let mut blob = Vec::with_capacity(HEADER_LEN + plain.len() + 16);
    blob.extend_from_slice(&MAGIC);
    blob.push(u8::from(input.passphrase.is_some()));
    blob.extend_from_slice(&[0; 3]);
    blob.extend_from_slice(&salt);
    blob.extend_from_slice(&argon.m_kib.to_le_bytes());
    blob.extend_from_slice(&argon.t.to_le_bytes());
    blob.extend_from_slice(&argon.p.to_le_bytes());
    blob.extend_from_slice(&input.nonce);
    blob.extend_from_slice(&commit);
    debug_assert_eq!(blob.len(), HEADER_LEN);
    let mut aad = blob.clone();
    aad.extend_from_slice(&input.send_id);
    let ct = XChaCha20Poly1305::new(&(*e).into())
        .encrypt(
            &XNonce::from(input.nonce),
            Payload {
                msg: &plain,
                aad: &aad,
            },
        )
        .map_err(|_| Error::Malformed)?;
    blob.extend_from_slice(&ct);
    Ok(Sealed {
        blob,
        open_token: keys.open_token,
    })
}

/// What the header says: whether a passphrase is needed, and how to stretch it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HeaderInfo {
    /// A passphrase is required.
    pub has_passphrase: bool,
    /// Argon2 salt (zero without a passphrase).
    pub salt: [u8; SALT_LEN],
    /// Argon2 cost (zero without a passphrase).
    pub argon: Argon,
}

/// Parse and check a payload's header (not its authenticity: that needs the key).
pub fn header_info(blob: &[u8]) -> Result<HeaderInfo, Error> {
    if blob.len() < MIN_BLOB || blob.len() > MAX_BLOB || blob[..8] != MAGIC || blob[9..12] != [0; 3]
    {
        return Err(Error::Malformed);
    }
    let le = |o: usize| u32::from_le_bytes(blob[o..o + 4].try_into().expect("4 bytes"));
    let salt: [u8; SALT_LEN] = blob[12..28].try_into().expect("16 bytes");
    let argon = Argon {
        m_kib: le(28),
        t: le(32),
        p: le(36),
    };
    match blob[8] {
        0 if salt == [0; SALT_LEN] && argon.m_kib == 0 && argon.t == 0 && argon.p == 0 => {
            Ok(HeaderInfo {
                has_passphrase: false,
                salt,
                argon,
            })
        }
        1 => {
            argon.check()?;
            Ok(HeaderInfo {
                has_passphrase: true,
                salt,
                argon,
            })
        }
        _ => Err(Error::Malformed),
    }
}

/// Check the commitment, then decrypt, with already derived keys.
pub fn open(blob: &[u8], send_id: &[u8; ID_LEN], keys: &Keys) -> Result<Opened, Error> {
    header_info(blob)?;
    let nonce: [u8; NONCE_LEN] = blob[40..64].try_into().expect("24 bytes");
    let commit: [u8; 32] = blob[64..96].try_into().expect("32 bytes");
    let (e, c) = enc_commit(&keys.key);
    if !bool::from(hmac32(&c, &nonce).ct_eq(&commit)) {
        return Err(Error::WrongKey);
    }
    let mut aad = blob[..HEADER_LEN].to_vec();
    aad.extend_from_slice(send_id);
    let plain = XChaCha20Poly1305::new(&(*e).into())
        .decrypt(
            &XNonce::from(nonce),
            Payload {
                msg: &blob[HEADER_LEN..],
                aad: &aad,
            },
        )
        .map(Zeroizing::new)
        .map_err(|_| Error::Corrupt)?;
    decode_plain(&plain)
}

/// Derive and open in one step (what the native tools use).
pub fn open_with(
    blob: &[u8],
    send_id: &[u8; ID_LEN],
    link_key: &[u8; KEY_LEN],
    passphrase: Option<&str>,
) -> Result<Opened, Error> {
    let info = header_info(blob)?;
    if info.has_passphrase != passphrase.is_some() {
        return Err(Error::Passphrase);
    }
    let keys = derive(
        link_key,
        send_id,
        passphrase.map(|p| (p, &info.salt, info.argon)),
    )?;
    open(blob, send_id, &keys)
}

/// A parsed link `https://<server>/s/<send_id>#1.<key>[.p]`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Link {
    /// Server origin, without a trailing slash.
    pub server: String,
    /// The send id.
    pub send_id: [u8; ID_LEN],
    /// The link key.
    pub link_key: [u8; KEY_LEN],
    /// The link says a passphrase is required.
    pub passphrase: bool,
}

impl Drop for Link {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.link_key);
    }
}

impl Link {
    /// The link text (the key is in the fragment, which browsers never send).
    pub fn to_url(&self) -> Zeroizing<String> {
        let server = self.server.trim_end_matches('/');
        // Room for all of it, so no copy of the key is left in an outgrown
        // buffer or in a temporary string.
        let mut url = Zeroizing::new(String::with_capacity(server.len() + 80));
        url.push_str(server);
        url.push_str("/s/");
        BASE64URL_NOPAD.encode_append(&self.send_id, &mut url);
        url.push_str("#1.");
        BASE64URL_NOPAD.encode_append(&self.link_key, &mut url);
        if self.passphrase {
            url.push_str(".p");
        }
        url
    }

    /// Parse a link; anything else is [`Error::Malformed`].
    pub fn parse(url: &str) -> Result<Link, Error> {
        let (head, frag) = url.split_once('#').ok_or(Error::Malformed)?;
        let (server, id) = head.rsplit_once("/s/").ok_or(Error::Malformed)?;
        let mut parts = frag.split('.');
        let (Some("1"), Some(key), p, None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(Error::Malformed);
        };
        let passphrase = match p {
            None => false,
            Some("p") => true,
            Some(_) => return Err(Error::Malformed),
        };
        let dec = |s: &str, n: usize| {
            let v = Zeroizing::new(
                BASE64URL_NOPAD
                    .decode(s.as_bytes())
                    .map_err(|_| Error::Malformed)?,
            );
            (v.len() == n).then_some(v).ok_or(Error::Malformed)
        };
        if !server.starts_with("https://") && !server.starts_with("http://127.0.0.1") {
            return Err(Error::Malformed);
        }
        Ok(Link {
            server: server.to_string(),
            send_id: dec(id, ID_LEN)?.as_slice().try_into().expect("16"),
            link_key: dec(key, KEY_LEN)?.as_slice().try_into().expect("32"),
            passphrase,
        })
    }
}

#[cfg(test)]
mod tests;
