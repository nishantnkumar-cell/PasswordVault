//! Item re-authorization seal — the sealed-item envelope, per-key KEK
//! derivation and binding checks (docs/design/item-reauth.md 3.2, 4 and 5).
//!
//! Sealing moves an item's secret fields into a [`SealedItem`] envelope that
//! lives in the item's hidden custom fields and opens only with the security
//! keys the envelope lists. This module is pure code: it does no I/O and
//! touches no hardware — callers run FIDO2 themselves and hand the
//! `hmac-secret` outputs to [`seal`] and [`unseal`].

use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{
    ItemId, crypto,
    error::Error,
    format,
    item::{Card, CustomField, Identity, ItemKind, KeyData, UrlEntry},
    rng,
    secret::{HwKey, Key},
    totp::TotpConfig,
};

/// Version of the sealed-item envelope this module writes and accepts.
pub const VERSION: u8 = 1;

/// Fewest security keys per envelope: sealing an item requires two, so one
/// lost key still opens it (design 9).
pub const MIN_KEYS: usize = 2;

/// Most security keys per envelope (design 3.2: "2..=4").
pub const MAX_KEYS: usize = 4;

/// HKDF info prefix of a key's KEK (design 4).
const KEK_LABEL: &[u8] = b"vault/item-seal-kek/v1";
/// AAD prefix of the `K_item` wrap under one key (design 4).
const WRAP_LABEL: &[u8] = b"vault/item-seal-key/v1";
/// AAD prefix of the body ciphertext (design 4).
const AAD_LABEL: &[u8] = b"vault/item-seal-aad/v1";

/// The AEAD plaintext (postcard of [`SealedFields`]) is zero-padded up to a
/// multiple of this many bytes before encryption (design 3.2).
const PAD: usize = 256;

/// One security key's inputs at seal time: what the caller ran FIDO2 with,
/// and the `hmac-secret` output it produced (design 4).
#[derive(Clone, Copy)]
pub struct SealKeyInput<'a> {
    /// WebAuthn raw id of the credential the secret was made with.
    pub credential_id: &'a [u8],
    /// Relying-party id: `secret-vault.local` for security keys, the
    /// passkey RP for phone PRF (design 3.2).
    pub rp_id: &'a str,
    /// Random PRF input; the FIDO2 salt is
    /// `SHA-256("WebAuthn PRF" || 0x00 || prf_input)` (format.md 4.2).
    pub prf_input: [u8; 32],
    /// `hmac-secret(credential_id, salt1)` with user verification.
    pub hw: &'a HwKey,
}

/// One security key's entry in a [`SealedItem`] envelope (design 3.2).
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SealKey {
    /// WebAuthn raw credential id, at most 1023 bytes.
    pub credential_id: Vec<u8>,
    /// Relying-party id the credential belongs to, at most 253 bytes.
    pub rp_id: String,
    /// Random PRF input the hmac-secret salt was built from.
    pub prf_input: [u8; 32],
    /// `K_item` wrapped under this key's KEK: 32 plaintext bytes plus the
    /// 16-byte tag.
    #[serde(with = "format::arr48")]
    pub wrapped: [u8; 48],
    /// Nonce of the wrap.
    pub nonce: [u8; 24],
    /// Commitment of the wrap, per format.md 4.4.
    pub commit: [u8; 32],
}

/// The sealed-item envelope: an item's secret fields, wrapped under a fresh
/// per-sealing key `K_item`, itself wrapped under each listed security key
/// (design 3.2). Stored as the hidden custom field `Vault sealed`, the
/// base64url (no padding) of [`SealedItem::to_bytes`].
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SealedItem {
    /// Envelope version, see [`VERSION`].
    pub version: u8,
    /// Random per sealing; binds every KEK, wrap and the body AAD to this
    /// envelope.
    pub seal_id: [u8; 16],
    /// Random per sealing; HKDF salt of every KEK and part of the body AAD.
    pub salt: [u8; 32],
    /// Security keys that can unwrap `K_item`, tried in order; 2..=4 of them.
    pub keys: Vec<SealKey>,
    /// Nonce of the body seal.
    pub nonce: [u8; 24],
    /// Commitment of the body seal, per format.md 4.4.
    pub commit: [u8; 32],
    /// AEAD of the postcard of [`SealedFields`], zero-padded to a multiple
    /// of [`PAD`] bytes before encryption.
    pub ciphertext: Vec<u8>,
}

impl SealedItem {
    /// The stored form: canonical postcard bytes. Callers store the
    /// base64url (no padding) of these in the item's `Vault sealed` custom
    /// field (design 3.2).
    pub fn to_bytes(&self) -> Vec<u8> {
        format::encode(self)
    }

    /// Decodes [`SealedItem::to_bytes`] output: refuses trailing bytes and
    /// non-canonical encodings, and checks the envelope's shape.
    pub fn from_bytes(bytes: &[u8]) -> Result<SealedItem, Error> {
        let item: SealedItem = format::decode_canonical(bytes)?;
        item.check_shape()?;
        Ok(item)
    }

    /// The structural checks every consumer relies on (design 3.2).
    fn check_shape(&self) -> Result<(), Error> {
        if self.version != VERSION {
            return Err(Error::Unsupported);
        }
        if self.keys.len() < MIN_KEYS || self.keys.len() > MAX_KEYS {
            return Err(Error::Malformed);
        }
        for (i, k) in self.keys.iter().enumerate() {
            // One credential listed twice is one physical key: losing it
            // would lose the item.
            if self.keys[..i]
                .iter()
                .any(|o| o.credential_id == k.credential_id)
            {
                return Err(Error::Malformed);
            }
            if k.credential_id.len() > format::MAX_CREDENTIAL_ID {
                return Err(Error::FactorMismatch);
            }
            if k.rp_id.len() > format::MAX_RP_ID {
                return Err(Error::FactorMismatch);
            }
        }
        Ok(())
    }
}

/// The item's secret fields as sealed inside a [`SealedItem`] envelope
/// (design 3.2). `item_id`, `kind` and `urls` are copies made at sealing
/// time; [`unseal`] checks them against the item's current values, so a
/// moved envelope or a changed URL or kind is refused.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct SealedFields {
    /// The item this envelope was sealed for.
    pub item_id: ItemId,
    /// The item's kind at sealing time, not zeroized (like [`ItemData::kind`]).
    #[zeroize(skip)]
    pub kind: ItemKind,
    /// The item's URLs at sealing time.
    pub urls: Vec<UrlEntry>,
    /// The item's password.
    pub password: String,
    /// TOTP seed and parameters, if any.
    pub totp: Option<TotpConfig>,
    /// The item's notes.
    pub notes: String,
    /// Payment card details, if any.
    pub card: Option<Card>,
    /// Name and address, if any.
    pub identity: Option<Identity>,
    /// The item's hidden custom fields.
    pub hidden_fields: Vec<CustomField>,
    /// The item's private key, if any.
    pub key: Option<KeyData>,
}

/// What [`unseal`] checks the sealed fields against: the item's current
/// identity. A mismatch means the envelope was moved to another item, or
/// the item's kind or URLs changed around it (design 5.2).
pub struct Binding<'a> {
    /// The item's id.
    pub item_id: ItemId,
    /// The item's kind.
    pub kind: ItemKind,
    /// The item's current URLs.
    pub urls: &'a [UrlEntry],
}

/// Seals `fields` under the given security keys (design 5.1). `keys` must
/// hold [`MIN_KEYS`]..=`[MAX_KEYS]` inputs, each with the `hmac-secret`
/// output of running FIDO2 with that credential and `prf_input`. Draws
/// `seal_id`, `salt` and `K_item` from `rng`.
pub fn seal(
    rng: &mut dyn crate::rng::SecureRandom,
    keys: &[SealKeyInput<'_>],
    fields: &SealedFields,
) -> Result<SealedItem, Error> {
    if keys.len() < MIN_KEYS || keys.len() > MAX_KEYS {
        return Err(Error::Malformed);
    }
    for (i, k) in keys.iter().enumerate() {
        if keys[..i].iter().any(|o| o.credential_id == k.credential_id) {
            return Err(Error::Malformed);
        }
        if k.credential_id.len() > format::MAX_CREDENTIAL_ID {
            return Err(Error::FactorMismatch);
        }
        if k.rp_id.len() > format::MAX_RP_ID {
            return Err(Error::FactorMismatch);
        }
    }
    let seal_id = rng::array(rng)?;
    let salt = rng::array(rng)?;
    let k_item = Key::from_bytes(rng::array(rng)?);

    let mut sealed_keys = Vec::with_capacity(keys.len());
    for (i, k) in keys.iter().enumerate() {
        let kek = derive_kek(k.hw.expose(), &salt, &seal_id, k.credential_id);
        let sealed = crypto::seal(rng, &kek, &wrap_aad(&seal_id, i), k_item.as_bytes())?;
        // The wrap plaintext is 32 bytes, so the ciphertext is always 48.
        let wrapped: [u8; 48] = sealed
            .ciphertext
            .try_into()
            .map_err(|_| Error::CorruptItem)?;
        sealed_keys.push(SealKey {
            credential_id: k.credential_id.to_vec(),
            rp_id: k.rp_id.to_string(),
            prf_input: k.prf_input,
            wrapped,
            nonce: sealed.nonce,
            commit: sealed.commit,
        });
    }

    // The body: postcard of the fields, zero-padded to a multiple of 256
    // bytes (design 3.2), encrypted under K_item.
    // Padded in a second buffer of the final size: growing the first in
    // place could move it and leave an unwiped copy of the secrets behind.
    let encoded = format::encode_secret(fields);
    let mut plaintext = Zeroizing::new(vec![0u8; encoded.len().next_multiple_of(PAD)]);
    plaintext[..encoded.len()].copy_from_slice(&encoded);
    let sealed = crypto::seal(rng, &k_item, &body_aad(&seal_id, &salt), &plaintext)?;
    Ok(SealedItem {
        version: VERSION,
        seal_id,
        salt,
        keys: sealed_keys,
        nonce: sealed.nonce,
        commit: sealed.commit,
        ciphertext: sealed.ciphertext,
    })
}

/// Opens a sealed envelope with the `hmac-secret` outputs of its keys, in
/// the order the envelope lists them (design 5.2). `hw` must hold one output
/// per listed key; a key the caller could not run (lost) should be passed
/// [`HwKey::new`], whose commitment cannot match, so unsealing moves on to
/// the next key. Returns the sealed fields after checking them against
/// `binding`.
pub fn unseal(
    item: &SealedItem,
    hw: &[HwKey],
    binding: &Binding<'_>,
) -> Result<SealedFields, Error> {
    item.check_shape()?;
    if hw.len() != item.keys.len() {
        return Err(Error::FactorMismatch);
    }
    let mut k_item = None;
    let mut damaged = false;
    for (i, (k, key_hw)) in item.keys.iter().zip(hw).enumerate() {
        let kek = derive_kek(key_hw.expose(), &item.salt, &item.seal_id, &k.credential_id);
        match crypto::open(
            &kek,
            &k.nonce,
            &k.commit,
            &k.wrapped,
            &wrap_aad(&item.seal_id, i),
        ) {
            Ok(wrapped) => {
                let bytes: [u8; 32] = wrapped
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::CorruptItem)?;
                k_item = Some(Key::from_bytes(bytes));
                break;
            }
            // Wrong key: try the next one.
            Err(crypto::OpenError::WrongKey) => {}
            // This key is right but its wrap is damaged; another key may
            // still open, and if none does the envelope is damaged.
            Err(crypto::OpenError::Corrupt) => damaged = true,
        }
    }
    let Some(k_item) = k_item else {
        return Err(if damaged {
            Error::CorruptItem
        } else {
            Error::WrongFactor
        });
    };

    let plaintext = crypto::open(
        &k_item,
        &item.nonce,
        &item.commit,
        &item.ciphertext,
        &body_aad(&item.seal_id, &item.salt),
    )
    .map_err(|_| Error::CorruptItem)?;

    // Strip the zero padding, then decode.
    let (fields, rest) =
        postcard::take_from_bytes::<SealedFields>(&plaintext).map_err(|_| Error::CorruptItem)?;
    if !rest.iter().all(|&b| b == 0) {
        return Err(Error::CorruptItem);
    }

    // Binding (design 5.2): the envelope belongs to this item, of this
    // kind, with these URLs.
    if fields.item_id != binding.item_id
        || fields.kind != binding.kind
        || fields.urls.as_slice() != binding.urls
    {
        return Err(Error::ItemAltered);
    }
    Ok(fields)
}

/// `KEK_i = HKDF(ikm = hw_i, salt = salt, info = label || seal_id ||
/// credential_id_i)` (design 4).
fn derive_kek(hw: &[u8], salt: &[u8; 32], seal_id: &[u8; 16], credential_id: &[u8]) -> Key {
    crypto::hkdf(hw, Some(salt), &[KEK_LABEL, seal_id, credential_id])
}

/// The wrap AAD: `vault/item-seal-key/v1 || seal_id || u8(i)` (design 4).
fn wrap_aad(seal_id: &[u8; 16], index: usize) -> Vec<u8> {
    let mut aad = Vec::with_capacity(WRAP_LABEL.len() + 17);
    aad.extend_from_slice(WRAP_LABEL);
    aad.extend_from_slice(seal_id);
    aad.push(index as u8);
    aad
}

/// The body AAD: `vault/item-seal-aad/v1 || seal_id || salt` (design 4).
fn body_aad(seal_id: &[u8; 16], salt: &[u8; 32]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(AAD_LABEL.len() + 16 + 32);
    aad.extend_from_slice(AAD_LABEL);
    aad.extend_from_slice(seal_id);
    aad.extend_from_slice(salt);
    aad
}

#[cfg(test)]
mod tests {
    use chacha20poly1305::{
        XChaCha20Poly1305, XNonce,
        aead::{Aead, KeyInit, Payload},
    };
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::{origin::MatchMode, rng::SecureRandom, tests::TestRng};

    const CRED_A: &[u8] = b"credential-a-0123456789abcdef";
    const CRED_B: &[u8] = b"credential-b-0123456789abcdef";
    const RP: &str = "secret-vault.local";
    const PRF_A: [u8; 32] = [0x11; 32];
    const PRF_B: [u8; 32] = [0x22; 32];
    const ITEM_ID: ItemId = [0x42; 16];

    /// Stand-in for FIDO2 `hmac-secret`: the real output depends on the
    /// credential and the PRF salt, so a flip of any byte of a key record
    /// changes that key's secret. Deterministic, so tests can recompute it.
    fn fake_hw(credential_id: &[u8], rp_id: &str, prf_input: &[u8; 32]) -> HwKey {
        let mut h = Sha256::new();
        h.update(b"vault-core fake hmac-secret/v1");
        h.update(credential_id);
        h.update(rp_id.as_bytes());
        h.update(prf_input);
        HwKey::new(h.finalize().into())
    }

    fn key_inputs<'a>(hw_a: &'a HwKey, hw_b: &'a HwKey) -> [SealKeyInput<'a>; 2] {
        [
            SealKeyInput {
                credential_id: CRED_A,
                rp_id: RP,
                prf_input: PRF_A,
                hw: hw_a,
            },
            SealKeyInput {
                credential_id: CRED_B,
                rp_id: RP,
                prf_input: PRF_B,
                hw: hw_b,
            },
        ]
    }

    fn both_hw() -> (HwKey, HwKey) {
        (fake_hw(CRED_A, RP, &PRF_A), fake_hw(CRED_B, RP, &PRF_B))
    }

    fn hw_of(item: &SealedItem) -> Vec<HwKey> {
        item.keys
            .iter()
            .map(|k| fake_hw(&k.credential_id, &k.rp_id, &k.prf_input))
            .collect()
    }

    fn url(s: &str) -> UrlEntry {
        UrlEntry {
            url: s.to_string(),
            mode: MatchMode::Origin,
            allow_http: false,
        }
    }

    fn fields() -> SealedFields {
        SealedFields {
            item_id: ITEM_ID,
            kind: crate::item::ItemKind::Login,
            urls: vec![url("https://example.com/mail")],
            password: "correct horse battery staple".to_string(),
            totp: Some(TotpConfig {
                secret: vec![7; 20],
                digits: 6,
                period: 30,
                algorithm: crate::totp::TotpAlgorithm::Sha1,
            }),
            notes: "sealed notes".to_string(),
            card: None,
            identity: None,
            hidden_fields: vec![CustomField {
                name: "branch".to_string(),
                value: "42".to_string(),
                kind: crate::item::FieldKind::Hidden,
            }],
            key: None,
        }
    }

    fn binding(f: &SealedFields) -> Binding<'_> {
        Binding {
            item_id: f.item_id,
            kind: f.kind,
            urls: &f.urls,
        }
    }

    fn seal_test(fields: &SealedFields) -> SealedItem {
        let (hw_a, hw_b) = both_hw();
        let inputs = key_inputs(&hw_a, &hw_b);
        seal(&mut TestRng(1), &inputs, fields).unwrap()
    }

    #[test]
    fn round_trip() {
        let fields = fields();
        let item = seal_test(&fields);
        let opened = unseal(&item, &hw_of(&item), &binding(&fields)).unwrap();
        assert!(opened == fields);
        // The stored form decodes back to the same envelope.
        let bytes = item.to_bytes();
        assert!(SealedItem::from_bytes(&bytes).unwrap() == item);
    }

    #[test]
    fn known_answer_matches_the_spec() {
        // Fixed hw_i (fake FIDO2 above), and with TestRng(1) fixed seal_id,
        // salt, K_item and every nonce: the envelope bytes are a vector.
        let fields = fields();
        let item = seal_test(&fields);

        // Recompute both layers from the spec's primitives (design 4).
        let enc = |k: &Key| crypto::hkdf(k.as_bytes(), None, &[b"vault/enc/v1"]);
        let commit = |k: &Key| crypto::hkdf(k.as_bytes(), None, &[b"vault/commit/v1"]);
        let aead =
            |k: &Key| -> XChaCha20Poly1305 { XChaCha20Poly1305::new(&(*enc(k).as_bytes()).into()) };

        // KEK layer: commitments and wraps under each key's KEK.
        for (i, k) in item.keys.iter().enumerate() {
            let hw = match i {
                0 => fake_hw(CRED_A, RP, &PRF_A),
                _ => fake_hw(CRED_B, RP, &PRF_B),
            };
            let kek = crypto::hkdf(
                hw.expose(),
                Some(&item.salt),
                &[KEK_LABEL, &item.seal_id, &k.credential_id],
            );
            assert_eq!(
                crypto::hmac(&commit(&kek), &[&k.nonce]),
                k.commit,
                "key {i} commitment"
            );
            let open = aead(&kek)
                .decrypt(
                    &XNonce::from(k.nonce),
                    Payload {
                        msg: &k.wrapped,
                        aad: &wrap_aad(&item.seal_id, i),
                    },
                )
                .unwrap();
            // The unwrap yields K_item; re-wrap it under the spec's AAD and
            // the stored wrap must come back byte for byte.
            let k_item = Key::from_bytes(open.as_slice().try_into().unwrap());
            let rewrapped = aead(&kek)
                .encrypt(
                    &XNonce::from(k.nonce),
                    Payload {
                        msg: k_item.as_bytes(),
                        aad: &wrap_aad(&item.seal_id, i),
                    },
                )
                .unwrap();
            assert_eq!(rewrapped.as_slice(), &k.wrapped[..], "key {i} wrap");
        }

        // Body layer: the same K_item must reproduce the body seal.
        let k_item = {
            let k = &item.keys[0];
            let hw = fake_hw(CRED_A, RP, &PRF_A);
            let kek = crypto::hkdf(
                hw.expose(),
                Some(&item.salt),
                &[KEK_LABEL, &item.seal_id, &k.credential_id],
            );
            let open = aead(&kek)
                .decrypt(
                    &XNonce::from(k.nonce),
                    Payload {
                        msg: &k.wrapped,
                        aad: &wrap_aad(&item.seal_id, 0),
                    },
                )
                .unwrap();
            Key::from_bytes(open.as_slice().try_into().unwrap())
        };
        let mut plaintext = format::encode_secret(&fields);
        const ZEROS: [u8; PAD] = [0u8; PAD];
        plaintext.extend_from_slice(&ZEROS[..(PAD - plaintext.len() % PAD) % PAD]);
        assert_eq!(plaintext.len() % PAD, 0, "padded to a multiple of 256");
        assert_eq!(
            crypto::hmac(&commit(&k_item), &[&item.nonce]),
            item.commit,
            "body commitment"
        );
        let body = aead(&k_item)
            .encrypt(
                &XNonce::from(item.nonce),
                Payload {
                    msg: &plaintext,
                    aad: &body_aad(&item.seal_id, &item.salt),
                },
            )
            .unwrap();
        assert_eq!(
            body.as_slice(),
            item.ciphertext.as_slice(),
            "body ciphertext"
        );

        // And the whole envelope is a fixed vector.
        let digest = Sha256::digest(item.to_bytes());
        let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "b92b7baab6de22772687bc304bd9123d268211dcdd2ab92a7f11a0be973591e4"
        );
    }

    #[test]
    fn wrong_key_is_refused() {
        let fields = fields();
        let item = seal_test(&fields);
        // Both keys wrong: no commitment matches.
        let wrong = [HwKey::new([9; 32]), HwKey::new([8; 32])];
        assert_eq!(
            unseal(&item, &wrong, &binding(&fields)).err(),
            Some(Error::WrongFactor)
        );
        // One key lost: the other opens it (design 9).
        let (_hw_a, hw_b) = both_hw();
        let one_lost = [HwKey::new([0; 32]), hw_b];
        assert!(unseal(&item, &one_lost, &binding(&fields)).unwrap() == fields);
    }

    #[test]
    fn moved_envelope_is_refused() {
        let fields = fields();
        let item = seal_test(&fields);
        // The same envelope unsealed for another item: the item_id, kind
        // and URL binding no longer match (design 5.2).
        let moved = Binding {
            item_id: [0x99; 16],
            kind: crate::item::ItemKind::Note,
            urls: &[url("https://other.example")],
        };
        assert_eq!(
            unseal(&item, &hw_of(&item), &moved).err(),
            Some(Error::ItemAltered)
        );
    }

    #[test]
    fn changed_urls_and_kind_are_refused() {
        let fields = fields();
        let item = seal_test(&fields);
        let changed_urls = Binding {
            item_id: ITEM_ID,
            kind: fields.kind,
            urls: &[url("https://example.com/changed")],
        };
        assert_eq!(
            unseal(&item, &hw_of(&item), &changed_urls).err(),
            Some(Error::ItemAltered)
        );
        let changed_kind = Binding {
            item_id: ITEM_ID,
            kind: crate::item::ItemKind::Card,
            urls: &fields.urls,
        };
        assert_eq!(
            unseal(&item, &hw_of(&item), &changed_kind).err(),
            Some(Error::ItemAltered)
        );
    }

    #[test]
    fn truncated_envelope_is_refused() {
        let item = seal_test(&fields());
        let bytes = item.to_bytes();
        for len in 0..bytes.len() {
            assert!(
                SealedItem::from_bytes(&bytes[..len]).is_err(),
                "truncated to {len}"
            );
        }
    }

    #[test]
    fn flipped_bytes_are_refused() {
        let fields = fields();
        let item = seal_test(&fields);
        let bytes = item.to_bytes();
        // Byte spans of the key records: a flip inside one record is refused
        // by that key, but the other key can still open the item — that is
        // why sealing uses two or more keys. Every other byte must refuse
        // the whole unseal.
        let records: Vec<Vec<u8>> = item.keys.iter().map(format::encode).collect();
        let spans: Vec<(usize, usize)> = records
            .iter()
            .map(|enc| {
                let at = bytes
                    .windows(enc.len())
                    .position(|w| w == enc.as_slice())
                    .expect("key record not found in the envelope");
                (at, at + enc.len())
            })
            .collect();
        for i in 0..bytes.len() {
            let mut b = bytes.clone();
            b[i] ^= 0x01;
            let Ok(parsed) = SealedItem::from_bytes(&b) else {
                continue; // refused at parse
            };
            // For a byte inside key record j, give key j its (changed) fake
            // secret and the other keys a secret that cannot match, so a
            // successful unseal would mean the flip was absorbed by another
            // key. Outside the records, every key keeps its secret and the
            // flip must refuse the whole unseal.
            let damaged = spans.iter().position(|&(a, b)| a <= i && i < b);
            let hw: Vec<HwKey> = parsed
                .keys
                .iter()
                .enumerate()
                .map(|(j, k)| match damaged {
                    Some(d) if j != d => HwKey::new([0xAA; 32]),
                    _ => fake_hw(&k.credential_id, &k.rp_id, &k.prf_input),
                })
                .collect();
            assert!(
                unseal(&parsed, &hw, &binding(&fields)).is_err(),
                "byte {i} (record {damaged:?})"
            );
        }
    }

    #[test]
    fn one_key_listed_twice_is_refused() {
        let (a, _) = both_hw();
        let item = seal_test(&fields());
        let mut doubled = item.clone();
        doubled.keys[1] = doubled.keys[0].clone();
        assert!(SealedItem::from_bytes(&doubled.to_bytes()).is_err());
        let key = SealKeyInput {
            credential_id: &item.keys[0].credential_id,
            rp_id: "secret-vault.local",
            prf_input: [1; 32],
            hw: &a,
        };
        assert!(seal(&mut crate::tests::TestRng(1), &[key, key], &fields()).is_err());
    }

    #[test]
    fn seal_refuses_bad_key_sets() {
        let fields = fields();
        let (hw_a, hw_b) = both_hw();
        let inputs = key_inputs(&hw_a, &hw_b);
        // One key: refused (design 9: the app requires two).
        assert_eq!(
            seal(&mut TestRng(2), &inputs[..1], &fields).err(),
            Some(Error::Malformed)
        );
        // Three keys: fine.
        let hw_c = fake_hw(b"third-key", RP, &[0x33; 32]);
        let third = SealKeyInput {
            credential_id: b"third-key",
            rp_id: RP,
            prf_input: [0x33; 32],
            hw: &hw_c,
        };
        let three = [inputs[0], inputs[1], third];
        assert!(seal(&mut TestRng(2), &three, &fields).is_ok());
        // Overlong credential: refused.
        let long_cred: [u8; format::MAX_CREDENTIAL_ID + 1] = [0; format::MAX_CREDENTIAL_ID + 1];
        let long = [
            SealKeyInput {
                credential_id: CRED_A,
                rp_id: RP,
                prf_input: PRF_A,
                hw: &hw_a,
            },
            SealKeyInput {
                credential_id: &long_cred,
                rp_id: RP,
                prf_input: PRF_B,
                hw: &hw_b,
            },
        ];
        assert_eq!(
            seal(&mut TestRng(2), &long, &fields).err(),
            Some(Error::FactorMismatch)
        );
        // Overlong RP: refused.
        let long_rp = "r".repeat(format::MAX_RP_ID + 1);
        let long = [
            SealKeyInput {
                credential_id: CRED_A,
                rp_id: RP,
                prf_input: PRF_A,
                hw: &hw_a,
            },
            SealKeyInput {
                credential_id: CRED_B,
                rp_id: &long_rp,
                prf_input: PRF_B,
                hw: &hw_b,
            },
        ];
        assert_eq!(
            seal(&mut TestRng(2), &long, &fields).err(),
            Some(Error::FactorMismatch)
        );
    }

    #[test]
    fn decoder_never_panics_on_random_bytes() {
        // Design 10: fuzz the SealedItem decoder. Deterministic stand-in:
        // random bytes of random length must decode or be refused, never
        // panic.
        let mut rng = TestRng(3);
        for len in 0..512usize {
            let mut bytes = vec![0u8; len];
            rng.fill(&mut bytes).unwrap();
            let _ = SealedItem::from_bytes(&bytes);
        }
    }
}
