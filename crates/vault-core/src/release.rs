//! Release signing (threat-model A6): the owner signs each release's
//! `SHA256SUMS.txt` with a hybrid ML-DSA-65 + Ed25519 key, and
//! `vault verify-release` checks it against the public key built into the
//! program. Both halves must verify, so a download stays trusted while either
//! algorithm holds.
//!
//! The key is the same construction as a sharing identity (format.md 3.2,
//! [`crate::identity`]): one 32-byte seed from which both signing keys are
//! derived. Signatures are made under their own context,
//! [`CONTEXT`], which goes into both the signed message and ML-DSA's context
//! string, so a release signature can never pass as a sharing signature or
//! the other way round.

use core::fmt;

use data_encoding::{BASE64, HEXLOWER_PERMISSIVE};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::identity::{Identity, PublicIdentity, SIGNATURE_LEN};
use crate::rng::{self, SecureRandom};

/// The signing context of release signatures.
pub const CONTEXT: &[u8] = b"secret-vault/release/v1";

/// ML-DSA-65 verifying key length.
const MLDSA_VK_LEN: usize = 1952;

/// Length of an encoded release public key: ML-DSA-65 then Ed25519.
pub const PUBLIC_KEY_LEN: usize = MLDSA_VK_LEN + 32;

/// Length of a release signature (the detached `.sig` file).
pub const RELEASE_SIGNATURE_LEN: usize = SIGNATURE_LEN;

/// What the committed public key file holds until the owner sets the key.
pub const PLACEHOLDER: &str = "PLACEHOLDER";

/// Why a release could not be checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReleaseError {
    /// The built-in public key is still the placeholder.
    Placeholder,
    /// The public key text is not a valid key.
    BadPublicKey,
    /// The seed text is not 64 hex digits.
    BadSeed,
    /// The signature is the wrong length.
    BadSignatureLength,
    /// The signature does not verify (either half, or both).
    BadSignature,
    /// A line of the checksum file is not `HASH  NAME`.
    BadSumsLine(usize),
    /// The file is not listed in the checksum file.
    NotListed(String),
    /// The file's SHA-256 differs from the listed one.
    HashMismatch(String),
}

impl fmt::Display for ReleaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ReleaseError::Placeholder => write!(
                f,
                "this build has no release signing key (contrib/release/release-signing.pub \
                 is still the placeholder), so it cannot check a release"
            ),
            ReleaseError::BadPublicKey => write!(f, "the release public key is malformed"),
            ReleaseError::BadSeed => write!(f, "the signing seed is not 64 hex digits"),
            ReleaseError::BadSignatureLength => write!(
                f,
                "the signature file is not a release signature ({RELEASE_SIGNATURE_LEN} bytes expected)"
            ),
            ReleaseError::BadSignature => write!(
                f,
                "BAD SIGNATURE: the checksum file was not signed by the Secret Vault release key, \
                 or it was changed after signing"
            ),
            ReleaseError::BadSumsLine(n) => {
                write!(f, "line {n} of the checksum file is not \"SHA256  NAME\"")
            }
            ReleaseError::NotListed(name) => {
                write!(f, "{name} is not listed in the checksum file")
            }
            ReleaseError::HashMismatch(name) => write!(
                f,
                "{name} DOES NOT MATCH the signed checksum: do not run it"
            ),
        }
    }
}

/// The owner's secret release signing key.
pub struct ReleaseSigner {
    id: Identity,
}

impl ReleaseSigner {
    /// A new random key.
    pub fn generate(rng: &mut dyn SecureRandom) -> Result<ReleaseSigner, crate::Error> {
        Ok(ReleaseSigner::from_seed(rng::array(rng)?))
    }

    /// The key with this seed.
    pub fn from_seed(seed: [u8; 32]) -> ReleaseSigner {
        ReleaseSigner {
            id: Identity::from_seed(seed),
        }
    }

    /// The key from its seed as 64 hex digits (surrounding whitespace is
    /// ignored), as kept in the RELEASE_SIGNING_SEED secret.
    pub fn from_seed_hex(text: &str) -> Result<ReleaseSigner, ReleaseError> {
        let bytes = Zeroizing::new(
            HEXLOWER_PERMISSIVE
                .decode(text.trim().as_bytes())
                .map_err(|_| ReleaseError::BadSeed)?,
        );
        let seed: [u8; 32] = bytes
            .as_slice()
            .try_into()
            .map_err(|_| ReleaseError::BadSeed)?;
        Ok(ReleaseSigner::from_seed(seed))
    }

    /// The seed as 64 lowercase hex digits, to store as a secret.
    pub fn seed_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(HEXLOWER_PERMISSIVE.encode(self.id.seed()))
    }

    /// The public key, to commit and build into the program.
    pub fn public_key(&self) -> ReleasePublicKey {
        let p = self.id.public();
        ReleasePublicKey {
            mldsa: p.mldsa,
            ed25519: p.ed25519,
        }
    }

    /// The detached hybrid signature over `msg` (the checksum file).
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>, crate::Error> {
        self.id.sign(CONTEXT, msg)
    }
}

/// The public release key built into the program.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleasePublicKey {
    mldsa: Vec<u8>,
    ed25519: [u8; 32],
}

impl ReleasePublicKey {
    /// The key as bytes: ML-DSA-65 verifying key then Ed25519 key.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut b = self.mldsa.clone();
        b.extend_from_slice(&self.ed25519);
        b
    }

    /// The key from [`ReleasePublicKey::to_bytes`].
    pub fn from_bytes(b: &[u8]) -> Result<ReleasePublicKey, ReleaseError> {
        if b.len() != PUBLIC_KEY_LEN {
            return Err(ReleaseError::BadPublicKey);
        }
        let ed25519: [u8; 32] = b[MLDSA_VK_LEN..].try_into().expect("32 bytes");
        ed25519_dalek::VerifyingKey::from_bytes(&ed25519)
            .map_err(|_| ReleaseError::BadPublicKey)?;
        Ok(ReleasePublicKey {
            mldsa: b[..MLDSA_VK_LEN].to_vec(),
            ed25519,
        })
    }

    /// The key as the text of the committed `.pub` file: base64, wrapped at
    /// 76 columns, after a comment line.
    pub fn to_text(&self) -> String {
        let b64 = BASE64.encode(&self.to_bytes());
        let mut s = String::from(
            "# Secret Vault release signing key (ML-DSA-65 + Ed25519), contrib/release/README.md\n",
        );
        for chunk in b64.as_bytes().chunks(76) {
            s.push_str(core::str::from_utf8(chunk).expect("base64 is ASCII"));
            s.push('\n');
        }
        s
    }

    /// Parse the `.pub` file: lines starting with `#` are comments, the rest
    /// is base64. Refuses the placeholder.
    pub fn from_text(text: &str) -> Result<ReleasePublicKey, ReleaseError> {
        let body: String = text
            .lines()
            .map(str::trim)
            .filter(|l| !l.starts_with('#'))
            .collect();
        if body.is_empty() || body == PLACEHOLDER {
            return Err(ReleaseError::Placeholder);
        }
        let bytes = BASE64
            .decode(body.as_bytes())
            .map_err(|_| ReleaseError::BadPublicKey)?;
        ReleasePublicKey::from_bytes(&bytes)
    }

    /// SHA-256 over the key bytes, in hex, to compare out of band.
    pub fn fingerprint(&self) -> String {
        HEXLOWER_PERMISSIVE.encode(&Sha256::digest(self.to_bytes()))
    }

    /// Check a detached signature over `msg`. Both the ML-DSA-65 and the
    /// Ed25519 half must verify.
    pub fn verify(&self, msg: &[u8], sig: &[u8]) -> Result<(), ReleaseError> {
        if sig.len() != RELEASE_SIGNATURE_LEN {
            return Err(ReleaseError::BadSignatureLength);
        }
        let p = PublicIdentity {
            kem: Vec::new(),
            mldsa: self.mldsa.clone(),
            ed25519: self.ed25519,
        };
        if p.verify(CONTEXT, msg, sig) {
            Ok(())
        } else {
            Err(ReleaseError::BadSignature)
        }
    }
}

/// One line of a checksum file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SumsEntry {
    /// The SHA-256 of the file.
    pub sha256: [u8; 32],
    /// The file name as listed.
    pub name: String,
}

/// Parse a `sha256sum` checksum file: `HASH  NAME` or `HASH *NAME` per line.
/// Blank lines are skipped.
pub fn parse_sums(text: &str) -> Result<Vec<SumsEntry>, ReleaseError> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let bad = || ReleaseError::BadSumsLine(i + 1);
        let (hash, rest) = line.split_once(' ').ok_or_else(bad)?;
        let name = rest
            .strip_prefix(' ')
            .or_else(|| rest.strip_prefix('*'))
            .ok_or_else(bad)?;
        let bytes = HEXLOWER_PERMISSIVE
            .decode(hash.as_bytes())
            .map_err(|_| bad())?;
        let sha256: [u8; 32] = bytes.as_slice().try_into().map_err(|_| bad())?;
        if name.is_empty() {
            return Err(bad());
        }
        out.push(SumsEntry {
            sha256,
            name: name.to_string(),
        });
    }
    Ok(out)
}

/// Check one file's SHA-256 against the entry for `name` in `sums`.
pub fn check_file(sums: &[SumsEntry], name: &str, sha256: &[u8; 32]) -> Result<(), ReleaseError> {
    let e = sums
        .iter()
        .find(|e| e.name == name)
        .ok_or_else(|| ReleaseError::NotListed(name.to_string()))?;
    if bool::from(subtle::ConstantTimeEq::ct_eq(&e.sha256[..], &sha256[..])) {
        Ok(())
    } else {
        Err(ReleaseError::HashMismatch(name.to_string()))
    }
}

/// A SHA-256 over a file read in pieces.
#[derive(Default)]
pub struct FileHasher(Sha256);

impl FileHasher {
    /// A new hasher.
    pub fn new() -> FileHasher {
        FileHasher::default()
    }

    /// Hash the next piece.
    pub fn update(&mut self, data: &[u8]) {
        self.0.update(data);
    }

    /// The SHA-256.
    pub fn finish(self) -> [u8; 32] {
        self.0.finalize().into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SUMS: &[u8] =
        b"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08  test.txt\n";

    fn signer() -> ReleaseSigner {
        // A throwaway key for tests only.
        ReleaseSigner::from_seed([7; 32])
    }

    #[test]
    fn round_trip() {
        let s = signer();
        let pk = s.public_key();
        let sig = s.sign(SUMS).unwrap();
        assert_eq!(sig.len(), RELEASE_SIGNATURE_LEN);
        pk.verify(SUMS, &sig).unwrap();
        // Through the text forms the owner and CI use.
        let s2 = ReleaseSigner::from_seed_hex(&s.seed_hex()).unwrap();
        assert_eq!(s2.public_key(), pk);
        let pk2 = ReleasePublicKey::from_text(&pk.to_text()).unwrap();
        assert_eq!(pk2, pk);
        pk2.verify(SUMS, &sig).unwrap();
        assert_eq!(pk.fingerprint().len(), 64);
    }

    #[test]
    fn one_byte_tamper_of_each_half_fails() {
        let s = signer();
        let pk = s.public_key();
        let sig = s.sign(SUMS).unwrap();
        for i in [0, 1000, MLDSA_SIG_LEN_FOR_TESTS - 1] {
            let mut t = sig.clone();
            t[i] ^= 1;
            assert_eq!(
                pk.verify(SUMS, &t),
                Err(ReleaseError::BadSignature),
                "ML-DSA byte {i}"
            );
        }
        for i in [MLDSA_SIG_LEN_FOR_TESTS, RELEASE_SIGNATURE_LEN - 1] {
            let mut t = sig.clone();
            t[i] ^= 1;
            assert_eq!(
                pk.verify(SUMS, &t),
                Err(ReleaseError::BadSignature),
                "Ed25519 byte {i}"
            );
        }
        let mut msg = SUMS.to_vec();
        msg[3] ^= 1;
        assert_eq!(pk.verify(&msg, &sig), Err(ReleaseError::BadSignature));
    }

    const MLDSA_SIG_LEN_FOR_TESTS: usize = RELEASE_SIGNATURE_LEN - 64;

    #[test]
    fn one_half_alone_fails() {
        let s = signer();
        let pk = s.public_key();
        let sig = s.sign(SUMS).unwrap();
        let ml_only = &sig[..MLDSA_SIG_LEN_FOR_TESTS];
        let ed_only = &sig[MLDSA_SIG_LEN_FOR_TESTS..];
        assert_eq!(
            pk.verify(SUMS, ml_only),
            Err(ReleaseError::BadSignatureLength)
        );
        assert_eq!(
            pk.verify(SUMS, ed_only),
            Err(ReleaseError::BadSignatureLength)
        );
        // Padded to full length with the other half zeroed.
        let mut ml_padded = sig.clone();
        ml_padded[MLDSA_SIG_LEN_FOR_TESTS..].fill(0);
        assert_eq!(pk.verify(SUMS, &ml_padded), Err(ReleaseError::BadSignature));
        let mut ed_padded = sig.clone();
        ed_padded[..MLDSA_SIG_LEN_FOR_TESTS].fill(0);
        assert_eq!(pk.verify(SUMS, &ed_padded), Err(ReleaseError::BadSignature));
        // A valid half from another key does not help.
        let other = ReleaseSigner::from_seed([8; 32]).sign(SUMS).unwrap();
        let mut mixed = sig.clone();
        mixed[MLDSA_SIG_LEN_FOR_TESTS..].copy_from_slice(&other[MLDSA_SIG_LEN_FOR_TESTS..]);
        assert_eq!(pk.verify(SUMS, &mixed), Err(ReleaseError::BadSignature));
    }

    #[test]
    fn wrong_context_fails() {
        let s = signer();
        let pk = s.public_key();
        // The same key signing for sharing (or any other context).
        let sharing = s.id.sign(b"vault/collection/v1", SUMS).unwrap();
        assert_eq!(pk.verify(SUMS, &sharing), Err(ReleaseError::BadSignature));
        // And a release signature does not pass in another context.
        let sig = s.sign(SUMS).unwrap();
        let p = s.id.public();
        assert!(p.verify(CONTEXT, SUMS, &sig));
        assert!(!p.verify(b"secret-vault/release/v2", SUMS, &sig));
        // A different key fails.
        let other = ReleaseSigner::from_seed([9; 32]).public_key();
        assert_eq!(other.verify(SUMS, &sig), Err(ReleaseError::BadSignature));
    }

    #[test]
    fn placeholder_refused() {
        assert_eq!(
            ReleasePublicKey::from_text("# comment\nPLACEHOLDER\n"),
            Err(ReleaseError::Placeholder)
        );
        assert_eq!(
            ReleasePublicKey::from_text(""),
            Err(ReleaseError::Placeholder)
        );
        assert_eq!(
            ReleasePublicKey::from_text("AAAA"),
            Err(ReleaseError::BadPublicKey)
        );
        // The committed file is either the placeholder or a valid key.
        let committed = include_str!("../../../contrib/release/release-signing.pub");
        match ReleasePublicKey::from_text(committed) {
            Ok(_) | Err(ReleaseError::Placeholder) => {}
            Err(e) => panic!("contrib/release/release-signing.pub: {e}"),
        }
        assert!(ReleaseSigner::from_seed_hex("abcd").is_err());
    }

    #[test]
    fn hash_mismatch_detected() {
        let sums = parse_sums(core::str::from_utf8(SUMS).unwrap()).unwrap();
        assert_eq!(sums.len(), 1);
        let mut h = FileHasher::new();
        h.update(b"te");
        h.update(b"st");
        let good = h.finish();
        check_file(&sums, "test.txt", &good).unwrap();
        let mut bad = good;
        bad[0] ^= 1;
        assert_eq!(
            check_file(&sums, "test.txt", &bad),
            Err(ReleaseError::HashMismatch("test.txt".into()))
        );
        assert_eq!(
            check_file(&sums, "other.txt", &good),
            Err(ReleaseError::NotListed("other.txt".into()))
        );
        assert_eq!(parse_sums("nothex  a\n"), Err(ReleaseError::BadSumsLine(1)));
        let star = parse_sums(&format!("{} *b.bin\n", "00".repeat(32))).unwrap();
        assert_eq!(star[0].name, "b.bin");
    }
}
