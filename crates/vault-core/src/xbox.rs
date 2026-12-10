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
//! `bind` names the recipient's fingerprint and the context's ids, so a box
//! cannot be replayed to another recipient or purpose. Only the labels of
//! [`Purpose`] can be used: one per feature, listed in format.md section 8.

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::Error;
use crate::crypto::{self, NONCE_LEN, OpenError, TAG_LEN};
use crate::rng::{self, SecureRandom};
use crate::xwing::{self, CIPHERTEXT_LEN, XWingSecret};

/// Largest plaintext a box carries (1 MiB, the secure-send file limit, plus
/// room for framing). Bigger inputs are refused before any crypto runs.
pub const MAX_PLAINTEXT: usize = 1024 * 1024 + 4096;

/// Bytes a box adds to its plaintext.
pub const OVERHEAD: usize = CIPHERTEXT_LEN + NONCE_LEN + 32 + 4 + TAG_LEN;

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
/// both the X-Wing secret and `extra`.
pub fn seal(
    rng: &mut dyn SecureRandom,
    pk: &[u8],
    purpose: Purpose,
    bind: &[u8],
    aad: &[u8],
    pt: &[u8],
    extra: Option<&[u8; 32]>,
) -> Result<Vec<u8>, Error> {
    if pt.len() > MAX_PLAINTEXT {
        return Err(Error::Malformed);
    }
    let (ct, ss) = xwing::encapsulate(pk, rng)?;
    let key = derive(&ss, extra, &ct, purpose, bind);
    let nonce: [u8; NONCE_LEN] = rng::array(rng)?;
    let sealed = crypto::seal_with_nonce(&key, nonce, &full_aad(purpose, aad), pt)?;
    let mut out = Vec::with_capacity(OVERHEAD + pt.len());
    out.extend_from_slice(&ct);
    out.extend_from_slice(&sealed.nonce);
    out.extend_from_slice(&sealed.commit);
    out.extend_from_slice(&(sealed.ciphertext.len() as u32).to_le_bytes());
    out.extend_from_slice(&sealed.ciphertext);
    Ok(out)
}

/// Open a box made by [`seal`] with the matching secret key and the same
/// `purpose`, `bind`, `aad` and `extra`.
///
/// Errors: [`Error::Malformed`] if the framing is wrong, [`Error::WrongFactor`]
/// if the key commitment does not match (another recipient, purpose, binding
/// or `extra`), [`Error::CorruptItem`] if the ciphertext or `aad` was altered.
pub fn open(
    sk: &XWingSecret,
    purpose: Purpose,
    bind: &[u8],
    aad: &[u8],
    boxed: &[u8],
    extra: Option<&[u8; 32]>,
) -> Result<vault_secmem::SecretVec, Error> {
    let head = CIPHERTEXT_LEN + NONCE_LEN + 32 + 4;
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
    let key = derive(&ss, extra, ct, purpose, bind);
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

    fn keys() -> (XWingSecret, Vec<u8>) {
        let sk = XWingSecret::from_seed([7; 32]);
        let pk = sk.public_key();
        (sk, pk)
    }

    #[test]
    fn round_trip_with_and_without_extra() {
        let (sk, pk) = keys();
        let mut rng = TestRng(1);
        let b = seal(
            &mut rng,
            &pk,
            Purpose::ShareWrap,
            b"fp",
            b"ad",
            b"hello",
            None,
        )
        .unwrap();
        assert_eq!(b.len(), OVERHEAD + 5);
        let pt = open(&sk, Purpose::ShareWrap, b"fp", b"ad", &b, None).unwrap();
        assert_eq!(pt.as_slice(), b"hello");

        let r = [9u8; 32];
        let b = seal(
            &mut rng,
            &pk,
            Purpose::EmergencyKey,
            b"g",
            b"",
            b"k",
            Some(&r),
        )
        .unwrap();
        assert_eq!(
            open(&sk, Purpose::EmergencyKey, b"g", b"", &b, Some(&r))
                .unwrap()
                .as_slice(),
            b"k"
        );
        // Without R, or with another R, the box does not open.
        assert_eq!(
            open(&sk, Purpose::EmergencyKey, b"g", b"", &b, None).err(),
            Some(Error::WrongFactor)
        );
        assert_eq!(
            open(&sk, Purpose::EmergencyKey, b"g", b"", &b, Some(&[8; 32])).err(),
            Some(Error::WrongFactor)
        );
    }

    #[test]
    fn empty_plaintext() {
        let (sk, pk) = keys();
        let b = seal(
            &mut TestRng(2),
            &pk,
            Purpose::ShareReturn,
            b"",
            b"",
            b"",
            None,
        )
        .unwrap();
        assert!(
            open(&sk, Purpose::ShareReturn, b"", b"", &b, None)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn known_answer_is_stable() {
        let (_, pk) = keys();
        let b = seal(
            &mut TestRng(3),
            &pk,
            Purpose::TravelRestore,
            b"bind",
            b"aad",
            b"vector",
            None,
        )
        .unwrap();
        let digest = hex(&Sha256::digest(&b));
        // Pinned: any change is a format change of every box (README B1).
        assert_eq!(digest, KAT_SHA256);
    }

    const KAT_SHA256: &str = "827311bb94c99ebd94692dc065df1f602b061e09f1f85b345e89ab6c6324da91";

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn hostile_inputs_are_refused() {
        let (sk, pk) = keys();
        let other = XWingSecret::from_seed([8; 32]);
        let mut rng = TestRng(4);
        let b = seal(
            &mut rng,
            &pk,
            Purpose::ShareWrap,
            b"fp",
            b"ad",
            b"secret",
            None,
        )
        .unwrap();

        // Wrong recipient, purpose, binding: commitment fails.
        for (k, p, bind) in [
            (&other, Purpose::ShareWrap, &b"fp"[..]),
            (&sk, Purpose::ShareReturn, b"fp"),
            (&sk, Purpose::EmergencyKey, b"fp"),
            (&sk, Purpose::TravelRestore, b"fp"),
            (&sk, Purpose::ShareWrap, b"fq"),
            (&sk, Purpose::ShareWrap, b""),
        ] {
            assert_eq!(
                open(k, p, bind, b"ad", &b, None).err(),
                Some(Error::WrongFactor)
            );
        }
        // Wrong AAD: commitment passes, AEAD fails.
        assert_eq!(
            open(&sk, Purpose::ShareWrap, b"fp", b"ae", &b, None).err(),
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
                open(&sk, Purpose::ShareWrap, b"fp", b"ad", &t, None).is_err(),
                "byte {i}"
            );
        }
        // Truncation and extension.
        for n in [0, 1, CIPHERTEXT_LEN, OVERHEAD - 1, b.len() - 1] {
            assert!(open(&sk, Purpose::ShareWrap, b"fp", b"ad", &b[..n], None).is_err());
        }
        let mut longer = b.clone();
        longer.push(0);
        assert_eq!(
            open(&sk, Purpose::ShareWrap, b"fp", b"ad", &longer, None).err(),
            Some(Error::Malformed)
        );
        // A length field that lies.
        let mut lie = b.clone();
        let at = CIPHERTEXT_LEN + NONCE_LEN + 32;
        lie[at..at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(
            open(&sk, Purpose::ShareWrap, b"fp", b"ad", &lie, None).err(),
            Some(Error::Malformed)
        );
        // Malformed public key and oversized plaintext.
        assert!(seal(&mut rng, &pk[1..], Purpose::ShareWrap, b"", b"", b"", None).is_err());
        let big = vec![0u8; MAX_PLAINTEXT + 1];
        assert_eq!(
            seal(&mut rng, &pk, Purpose::ShareWrap, b"", b"", &big, None).err(),
            Some(Error::Malformed)
        );
    }

    #[test]
    fn two_seals_differ() {
        let (_, pk) = keys();
        let mut rng = TestRng(5);
        let a = seal(&mut rng, &pk, Purpose::ShareWrap, b"", b"", b"x", None).unwrap();
        let b = seal(&mut rng, &pk, Purpose::ShareWrap, b"", b"", b"x", None).unwrap();
        assert_ne!(a, b);
    }
}
