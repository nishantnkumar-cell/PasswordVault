//! The X-Wing box (docs/design/README.md B1): a message sealed to one X-Wing
//! public key, used by split recovery, emergency access and travel restore.
//!
//! ```text
//! seal(pk, purpose, bind, aad, pt [, extra]):
//!   (ct, ss) = X-Wing.Encapsulate(pk)                     ct: 1120 bytes
//!   K        = HKDF(ikm = ss [|| extra], salt = SHA-256(ct), info = label || bind)
//!   nonce    = random(24)
//!   commit   = HMAC-SHA256(K_commit(K), nonce)            format.md 4.4
//!   c        = XChaCha20-Poly1305(K_enc(K), nonce, pt, aad = label || aad)
//!   output   = ct || nonce || commit || u32 LE len(c) || c
//! ```
//!
//! `bind` is a [`Bind`]: the recipient's fingerprint and the context's ids,
//! each length-prefixed, so a box cannot be replayed to another recipient or
//! purpose and two different bindings never encode the same. Only the labels
//! of [`Purpose`] can be used: one per feature, listed in format.md 8.1.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::Error;
use crate::crypto::{self, NONCE_LEN, OpenError, TAG_LEN};
use crate::rng::{self, SecureRandom};
use crate::xwing::{self, CIPHERTEXT_LEN, XWingSecret};

/// Largest plaintext a box carries (1 MiB, the secure-send file limit, plus
/// room for framing). Bigger inputs are refused before any crypto runs.
pub const MAX_PLAINTEXT: usize = 1024 * 1024 + 4096;

/// The first byte of every box: the format version.
const VERSION: u8 = 1;

/// Bytes a box adds to its plaintext.
pub const OVERHEAD: usize = 1 + CIPHERTEXT_LEN + NONCE_LEN + 32 + 4 + TAG_LEN;

/// What a box is for. Each purpose has its own label, so a box made for one
/// can never be opened as another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Purpose {
    /// A recovery share sent to its holder (recovery-split.md 2.3).
    ShareWrap,
    /// A share returned to the recovering device (recovery-split.md 2.4).
    ShareReturn,
    /// The emergency copy key, sealed to the grantee (emergency-access.md).
    EmergencyKey,
    /// A travel collection's key, restored to a device (travel-mode.md).
    TravelRestore,
}

impl Purpose {
    /// The domain-separation label (format.md section 8).
    pub fn label(self) -> &'static [u8] {
        match self {
            Purpose::ShareWrap => b"vault/share-wrap/v1",
            Purpose::ShareReturn => b"vault/share-return/v1",
            Purpose::EmergencyKey => b"vault/emergency-key/v1",
            Purpose::TravelRestore => b"vault/travel-restore/v1",
        }
    }
}

/// Who a box is for and in what context. Encoded as
/// `recipient_fp || u16 LE count || (u16 LE len || id)*`, so no two
/// bindings encode to the same bytes.
#[derive(Clone, Copy, Debug)]
pub struct Bind<'a> {
    /// Fingerprint of the recipient's key (never all zero).
    pub recipient_fp: [u8; 32],
    /// The context's ids (set, grant, request, collection...), in a fixed
    /// order defined by each feature. At most 16, each at most 1 KiB.
    pub ids: &'a [&'a [u8]],
}

impl Bind<'_> {
    fn encode(&self) -> Result<Vec<u8>, Error> {
        if self.recipient_fp == [0; 32] || self.ids.len() > 16 {
            return Err(Error::Malformed);
        }
        let mut v = Vec::with_capacity(34 + self.ids.iter().map(|i| 2 + i.len()).sum::<usize>());
        v.extend_from_slice(&self.recipient_fp);
        v.extend_from_slice(&(self.ids.len() as u16).to_le_bytes());
        for id in self.ids {
            if id.len() > 1024 {
                return Err(Error::Malformed);
            }
            v.extend_from_slice(&(id.len() as u16).to_le_bytes());
            v.extend_from_slice(id);
        }
        Ok(v)
    }
}

/// The emergency key must carry the release secret `R`, and nothing else may:
/// without this, forgetting `R` would make a box that opens at once.
fn check_extra(purpose: Purpose, extra: Option<&[u8; 32]>) -> Result<(), Error> {
    if extra.is_some() == (purpose == Purpose::EmergencyKey) {
        Ok(())
    } else {
        Err(Error::Malformed)
    }
}

fn derive(
    ss: &[u8; 32],
    extra: Option<&[u8; 32]>,
    ct: &[u8],
    purpose: Purpose,
    bind: &[u8],
) -> crate::secret::Key {
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(ss);
    let ikm_len = match extra {
        Some(e) => {
            ikm[32..].copy_from_slice(e);
            64
        }
        None => 32,
    };
    let salt: [u8; 32] = Sha256::digest(ct).into();
    crypto::hkdf(&ikm[..ikm_len], Some(&salt), &[purpose.label(), bind])
}

fn full_aad(purpose: Purpose, aad: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(purpose.label().len() + aad.len());
    v.extend_from_slice(purpose.label());
    v.extend_from_slice(aad);
    v
}

/// Seal `pt` to the X-Wing public key `pk`.
///
/// `extra` is a second 32-byte secret mixed into the key (emergency access:
/// the release secret `R` the server holds back), so the box opens only with
/// both the X-Wing secret and `extra`. [`Purpose::EmergencyKey`] requires it
/// and every other purpose refuses it.
pub fn seal(
    rng: &mut dyn SecureRandom,
    pk: &[u8],
    purpose: Purpose,
    bind: &Bind<'_>,
    aad: &[u8],
    pt: &[u8],
    extra: Option<&[u8; 32]>,
) -> Result<Vec<u8>, Error> {
    check_extra(purpose, extra)?;
    if pt.len() > MAX_PLAINTEXT {
        return Err(Error::Malformed);
    }
    let bind = bind.encode()?;
    let (ct, ss) = xwing::encapsulate(pk, rng)?;
    let key = derive(&ss, extra, &ct, purpose, &bind);
    let nonce: [u8; NONCE_LEN] = rng::array(rng)?;
    let sealed = crypto::seal_with_nonce(&key, nonce, &full_aad(purpose, aad), pt)?;
    let mut out = Vec::with_capacity(OVERHEAD + pt.len());
    out.push(VERSION);
    out.extend_from_slice(&ct);
    out.extend_from_slice(&sealed.nonce);
    out.extend_from_slice(&sealed.commit);
    out.extend_from_slice(&(sealed.ciphertext.len() as u32).to_le_bytes());
    out.extend_from_slice(&sealed.ciphertext);
    Ok(out)
}

/// Open a box made by [`seal`] with the matching secret key (callers outside
/// the crate use [`crate::identity::Identity::open_box`], so the X-Wing
/// secret never leaves `vault-core`) and the same
/// `purpose`, `bind`, `aad` and `extra`.
///
/// Errors: [`Error::Malformed`] if the framing is wrong, [`Error::WrongFactor`]
/// if the key commitment does not match (another recipient, purpose, binding
/// or `extra`), [`Error::CorruptItem`] if the ciphertext or `aad` was altered.
pub(crate) fn open(
    sk: &XWingSecret,
    purpose: Purpose,
    bind: &Bind<'_>,
    aad: &[u8],
    boxed: &[u8],
    extra: Option<&[u8; 32]>,
) -> Result<vault_secmem::SecretVec, Error> {
    check_extra(purpose, extra)?;
    let bind = bind.encode()?;
    let head = CIPHERTEXT_LEN + NONCE_LEN + 32 + 4;
    let Some((&VERSION, boxed)) = boxed.split_first() else {
        return Err(Error::Malformed);
    };
    if boxed.len() < head + TAG_LEN || boxed.len() - head - TAG_LEN > MAX_PLAINTEXT {
        return Err(Error::Malformed);
    }
    let (ct, rest) = boxed.split_at(CIPHERTEXT_LEN);
    let (nonce, rest) = rest.split_at(NONCE_LEN);
    let (commit, rest) = rest.split_at(32);
    let (len, c) = rest.split_at(4);
    let len = u32::from_le_bytes(len.try_into().expect("4 bytes")) as usize;
    if len != c.len() {
        return Err(Error::Malformed);
    }
    let ss = sk.decapsulate(ct)?;
    let key = derive(&ss, extra, ct, purpose, &bind);
    let nonce: [u8; NONCE_LEN] = nonce.try_into().expect("24 bytes");
    let commit: [u8; 32] = commit.try_into().expect("32 bytes");
    crypto::open(&key, &nonce, &commit, c, &full_aad(purpose, aad)).map_err(|e| match e {
        OpenError::WrongKey => Error::WrongFactor,
        OpenError::Corrupt => Error::CorruptItem,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::TestRng;
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};

    const FP: [u8; 32] = [0x11; 32];

    fn bind<'a>(ids: &'a [&'a [u8]]) -> Bind<'a> {
        Bind {
            recipient_fp: FP,
            ids,
        }
    }

    fn keys() -> (XWingSecret, Vec<u8>) {
        let sk = XWingSecret::from_seed([7; 32]);
        let pk = sk.public_key();
        (sk, pk)
    }

    #[test]
    fn round_trip_with_and_without_extra() {
        let (sk, pk) = keys();
        let mut rng = TestRng(1);
        let b0 = bind(&[b"set"]);
        let b = seal(
            &mut rng,
            &pk,
            Purpose::ShareWrap,
            &b0,
            b"ad",
            b"hello",
            None,
        )
        .unwrap();
        assert_eq!(b.len(), OVERHEAD + 5);
        let pt = open(&sk, Purpose::ShareWrap, &b0, b"ad", &b, None).unwrap();
        assert_eq!(pt.as_slice(), b"hello");
        // Only the emergency key takes `extra`.
        assert_eq!(
            open(&sk, Purpose::ShareWrap, &b0, b"ad", &b, Some(&[0; 32])).err(),
            Some(Error::Malformed)
        );
        assert!(
            seal(
                &mut rng,
                &pk,
                Purpose::ShareWrap,
                &b0,
                b"",
                b"k",
                Some(&[0; 32])
            )
            .is_err()
        );
        assert!(seal(&mut rng, &pk, Purpose::EmergencyKey, &b0, b"", b"k", None).is_err());
        // An unknown format version is refused.
        let mut v2 = b.clone();
        v2[0] = 2;
        assert_eq!(
            open(&sk, Purpose::ShareWrap, &b0, b"ad", &v2, None).err(),
            Some(Error::Malformed)
        );

        let r = [9u8; 32];
        let g = bind(&[b"grant"]);
        let b = seal(
            &mut rng,
            &pk,
            Purpose::EmergencyKey,
            &g,
            b"",
            b"k",
            Some(&r),
        )
        .unwrap();
        assert_eq!(
            open(&sk, Purpose::EmergencyKey, &g, b"", &b, Some(&r))
                .unwrap()
                .as_slice(),
            b"k"
        );
        // Without R the call is refused; with another R the box does not open.
        assert_eq!(
            open(&sk, Purpose::EmergencyKey, &g, b"", &b, None).err(),
            Some(Error::Malformed)
        );
        assert_eq!(
            open(&sk, Purpose::EmergencyKey, &g, b"", &b, Some(&[8; 32])).err(),
            Some(Error::WrongFactor)
        );
    }

    #[test]
    fn empty_plaintext() {
        let (sk, pk) = keys();
        let b0 = bind(&[]);
        let b = seal(
            &mut TestRng(2),
            &pk,
            Purpose::ShareReturn,
            &b0,
            b"",
            b"",
            None,
        )
        .unwrap();
        assert!(
            open(&sk, Purpose::ShareReturn, &b0, b"", &b, None)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn bindings_never_collide() {
        // ("ab","c") and ("a","bc") and ("abc") concatenate to the same bytes
        // but must encode differently.
        let encs: Vec<Vec<u8>> = [&[&b"ab"[..], b"c"][..], &[b"a", b"bc"], &[b"abc"], &[]]
            .iter()
            .map(|ids| bind(ids).encode().unwrap())
            .collect();
        for i in 0..encs.len() {
            for j in i + 1..encs.len() {
                assert_ne!(encs[i], encs[j]);
            }
        }
        // And a box for one does not open as another.
        let (sk, pk) = keys();
        let a = bind(&[b"ab", b"c"]);
        let b = bind(&[b"a", b"bc"]);
        let x = seal(
            &mut TestRng(6),
            &pk,
            Purpose::ShareWrap,
            &a,
            b"",
            b"s",
            None,
        )
        .unwrap();
        assert_eq!(
            open(&sk, Purpose::ShareWrap, &b, b"", &x, None).err(),
            Some(Error::WrongFactor)
        );
        // A zero fingerprint, too many or too long ids are refused.
        let z = Bind {
            recipient_fp: [0; 32],
            ids: &[],
        };
        assert!(seal(&mut TestRng(6), &pk, Purpose::ShareWrap, &z, b"", b"", None).is_err());
        assert_eq!(
            open(&sk, Purpose::ShareWrap, &z, b"", &x, None).err(),
            Some(Error::Malformed)
        );
        let many = [&b""[..]; 17];
        assert!(bind(&many).encode().is_err());
        let long = [0u8; 1025];
        assert!(bind(&[&long]).encode().is_err());
    }

    /// The box recomputed from the spec (format.md 8.1) with the crates
    /// directly, not through `derive`, so a bug shared by `seal` and `open`
    /// cannot hide; then a pinned digest of the whole box.
    #[test]
    fn known_answer_matches_the_spec() {
        let (sk, pk) = keys();
        let ids: [&[u8]; 1] = [b"ctx"];
        let b0 = bind(&ids);
        let boxed = seal(
            &mut TestRng(3),
            &pk,
            Purpose::TravelRestore,
            &b0,
            b"aad",
            b"vector",
            None,
        )
        .unwrap();
        assert_eq!(boxed[0], 1);
        let (ct, rest) = boxed[1..].split_at(CIPHERTEXT_LEN);
        let (nonce, rest) = rest.split_at(24);
        let (commit, rest) = rest.split_at(32);
        let c = &rest[4..];
        let ss = sk.decapsulate(ct).unwrap();
        let mut bind_bytes = FP.to_vec();
        bind_bytes.extend_from_slice(&[1, 0, 3, 0]);
        bind_bytes.extend_from_slice(b"ctx");
        let salt = Sha256::digest(ct);
        let hk = hkdf::Hkdf::<Sha256>::new(Some(&salt), ss.as_ref());
        let mut k = [0u8; 32];
        hk.expand_multi_info(&[b"vault/travel-restore/v1", &bind_bytes], &mut k)
            .unwrap();
        let sub = |label: &[u8]| {
            let mut o = [0u8; 32];
            hkdf::Hkdf::<Sha256>::new(None, &k)
                .expand(label, &mut o)
                .unwrap();
            o
        };
        use hmac::Mac;
        let mut mac = <hmac::Hmac<Sha256>>::new_from_slice(&sub(b"vault/commit/v1")).unwrap();
        mac.update(nonce);
        assert_eq!(mac.finalize().into_bytes().as_slice(), commit);
        let pt = chacha20poly1305::XChaCha20Poly1305::new(&sub(b"vault/enc/v1").into())
            .decrypt(
                nonce.try_into().unwrap(),
                Payload {
                    msg: c,
                    aad: b"vault/travel-restore/v1aad",
                },
            )
            .unwrap();
        assert_eq!(pt, b"vector");
        // Pinned: any change is a format change of every box (README B1).
        let digest: String = Sha256::digest(&boxed)
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect();
        assert_eq!(digest, KAT_SHA256);
    }

    const KAT_SHA256: &str = "9a168d4420e4987bca66b09e0168cd50e61fd535224f01f511c38271ea1857b4";

    #[test]
    fn hostile_inputs_are_refused() {
        let (sk, pk) = keys();
        let other = XWingSecret::from_seed([8; 32]);
        let mut rng = TestRng(4);
        let fp = bind(&[b"fp"]);
        let b = seal(
            &mut rng,
            &pk,
            Purpose::ShareWrap,
            &fp,
            b"ad",
            b"secret",
            None,
        )
        .unwrap();

        // Wrong recipient, purpose, binding: commitment fails.
        let fq = bind(&[b"fq"]);
        let none = bind(&[]);
        let other_fp = Bind {
            recipient_fp: [0x12; 32],
            ids: &[b"fp"],
        };
        for (k, p, bd) in [
            (&other, Purpose::ShareWrap, &fp),
            (&sk, Purpose::ShareReturn, &fp),
            (&sk, Purpose::TravelRestore, &fp),
            (&sk, Purpose::ShareWrap, &fq),
            (&sk, Purpose::ShareWrap, &none),
            (&sk, Purpose::ShareWrap, &other_fp),
        ] {
            assert_eq!(
                open(k, p, bd, b"ad", &b, None).err(),
                Some(Error::WrongFactor)
            );
        }
        // Wrong AAD: commitment passes, AEAD fails.
        assert_eq!(
            open(&sk, Purpose::ShareWrap, &fp, b"ae", &b, None).err(),
            Some(Error::CorruptItem)
        );
        // Single-byte changes are refused: every byte after the X-Wing
        // ciphertext, and a spread of bytes inside it (each check runs a
        // decapsulation, which is slow in debug builds).
        let picks = (0..CIPHERTEXT_LEN).step_by(53).chain([CIPHERTEXT_LEN - 1]);
        for i in picks.chain(CIPHERTEXT_LEN..b.len()) {
            let mut t = b.clone();
            t[i] ^= 0x01;
            assert!(
                open(&sk, Purpose::ShareWrap, &fp, b"ad", &t, None).is_err(),
                "byte {i}"
            );
        }
        // The X-Wing ciphertext of another box spliced in.
        let b2 = seal(
            &mut rng,
            &pk,
            Purpose::ShareWrap,
            &fp,
            b"ad",
            b"secret",
            None,
        )
        .unwrap();
        let mut spliced = b2[..1 + CIPHERTEXT_LEN].to_vec();
        spliced.extend_from_slice(&b[1 + CIPHERTEXT_LEN..]);
        assert_eq!(
            open(&sk, Purpose::ShareWrap, &fp, b"ad", &spliced, None).err(),
            Some(Error::WrongFactor)
        );
        // An all-zero (low-order X25519 part) ciphertext fails cleanly.
        let mut zero = b.clone();
        zero[1..1 + CIPHERTEXT_LEN].fill(0);
        assert!(open(&sk, Purpose::ShareWrap, &fp, b"ad", &zero, None).is_err());
        // Truncation and extension.
        for n in [0, 1, CIPHERTEXT_LEN, OVERHEAD - 1, b.len() - 1] {
            assert!(open(&sk, Purpose::ShareWrap, &fp, b"ad", &b[..n], None).is_err());
        }
        let mut longer = b.clone();
        longer.push(0);
        assert_eq!(
            open(&sk, Purpose::ShareWrap, &fp, b"ad", &longer, None).err(),
            Some(Error::Malformed)
        );
        // A length field that lies.
        let mut lie = b.clone();
        let at = 1 + CIPHERTEXT_LEN + NONCE_LEN + 32;
        lie[at..at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            open(&sk, Purpose::ShareWrap, &fp, b"ad", &lie, None).err(),
            Some(Error::Malformed)
        );
        // Malformed public key and oversized plaintext.
        assert!(seal(&mut rng, &pk[1..], Purpose::ShareWrap, &fp, b"", b"", None).is_err());
        let big = vec![0u8; MAX_PLAINTEXT + 1];
        assert_eq!(
            seal(&mut rng, &pk, Purpose::ShareWrap, &fp, b"", &big, None).err(),
            Some(Error::Malformed)
        );
    }

    #[test]
    fn two_seals_differ() {
        let (_, pk) = keys();
        let mut rng = TestRng(5);
        let b0 = bind(&[]);
        let a = seal(&mut rng, &pk, Purpose::ShareWrap, &b0, b"", b"x", None).unwrap();
        let b = seal(&mut rng, &pk, Purpose::ShareWrap, &b0, b"", b"x", None).unwrap();
        assert_ne!(a, b);
    }
}
