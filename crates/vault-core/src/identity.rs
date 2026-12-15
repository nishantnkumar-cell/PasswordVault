//! A person's sharing identity (format.md 3.2): one 32-byte seed, from which
//! an X-Wing key (to receive a shared collection's key) and a hybrid
//! ML-DSA-65 + Ed25519 signing key (to sign a collection's member list) are
//! derived. The seed lives in the person's own vault, never in a shared one.

use ed25519_dalek::{Signer, Verifier};
use ml_dsa::{EncodedSignature, EncodedVerifyingKey, KeyGen, MlDsa65, Signature};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::Error;
use crate::crypto;
use crate::format;
use crate::rng::{self, SecureRandom};
use crate::xwing::{self, XWingSecret};

/// ML-DSA-65 verifying key length.
pub(crate) const MLDSA_VK_LEN: usize = 1952;
/// ML-DSA-65 signature length.
const MLDSA_SIG_LEN: usize = 3309;
/// Length of a hybrid signature: ML-DSA-65 then Ed25519.
pub const SIGNATURE_LEN: usize = MLDSA_SIG_LEN + 64;

/// A person's secret sharing identity.
#[derive(Clone)]
pub struct Identity {
    seed: Zeroizing<[u8; 32]>,
}

/// The public half of an [`Identity`], which others need to share with that
/// person and to check what they signed.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct PublicIdentity {
    /// X-Wing encapsulation key, 1216 bytes.
    pub kem: Vec<u8>,
    /// ML-DSA-65 verifying key, 1952 bytes.
    pub mldsa: Vec<u8>,
    /// Ed25519 verifying key.
    pub ed25519: [u8; 32],
}

impl Identity {
    /// A new random identity.
    pub fn generate(rng: &mut dyn SecureRandom) -> Result<Identity, Error> {
        Ok(Identity::from_seed(rng::array(rng)?))
    }

    /// The identity with this seed.
    pub fn from_seed(seed: [u8; 32]) -> Identity {
        Identity {
            seed: Zeroizing::new(seed),
        }
    }

    /// The seed, for keeping the identity in the person's own vault.
    pub fn seed(&self) -> &[u8; 32] {
        &self.seed
    }

    fn part(&self, label: &[u8]) -> Zeroizing<[u8; 32]> {
        let k = crypto::hkdf(self.seed.as_ref(), None, &[b"vault/identity/v1/", label]);
        Zeroizing::new(*k.as_bytes())
    }

    pub(crate) fn kem(&self) -> XWingSecret {
        XWingSecret::from_seed(*self.part(b"kem"))
    }

    fn mldsa(&self) -> ml_dsa::KeyPair<MlDsa65> {
        mldsa_key_pair(&self.part(b"mldsa"))
    }

    fn ed25519(&self) -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&self.part(b"ed25519"))
    }

    /// The public half.
    pub fn public(&self) -> PublicIdentity {
        PublicIdentity {
            kem: self.kem().public_key(),
            mldsa: mldsa_public(&self.mldsa()),
            ed25519: self.ed25519().verifying_key().to_bytes(),
        }
    }

    /// Sign `msg` for `context` with both keys. The signature only verifies
    /// if both halves do.
    pub(crate) fn sign(&self, context: &[u8], msg: &[u8]) -> Result<Vec<u8>, Error> {
        hybrid_sign(&self.mldsa(), &self.ed25519(), context, msg)
    }

    /// Sign `msg` for one of the allowed [`SignContext`]s (ML-DSA-65 then
    /// Ed25519, both required to verify).
    ///
    /// The list limits what this crate's callers can sign, not what one kind
    /// of key may sign: a verifier must check that the signing key is allowed
    /// that role (a standby key, say, must not revoke devices).
    pub fn sign_for(&self, context: SignContext, msg: &[u8]) -> Result<Vec<u8>, Error> {
        self.sign(context.as_bytes(), msg)
    }

    /// Open an X-Wing box ([`crate::xbox`]) sealed to this identity's
    /// public `kem` key. The X-Wing secret stays inside this crate.
    pub fn open_box(
        &self,
        purpose: crate::xbox::Purpose,
        bind: &crate::xbox::Bind<'_>,
        aad: &[u8],
        boxed: &[u8],
        extra: Option<&[u8; 32]>,
    ) -> Result<vault_secmem::SecretVec, Error> {
        // A box bound to someone else is not for this identity, whatever
        // key it was sealed to.
        if bind.recipient_fp != self.public().fingerprint() {
            return Err(Error::WrongFactor);
        }
        crate::xbox::open(&self.kem(), purpose, bind, aad, boxed, extra)
    }
}

/// The signature contexts that code outside this crate may sign and verify
/// with a sharing identity or a device key (docs/design/README.md B2). The
/// shared-collection member list context is deliberately not here: only
/// `collection.rs` signs those. This is a guard against mistakes, not a
/// security boundary: whoever holds the identity seed can sign anything.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SignContext {
    /// A recovery share delivery (recovery-split.md).
    Share,
    /// A recovery share returned to the recovering device.
    ShareReturn,
    /// An emergency access grant (emergency-access.md).
    Emergency,
    /// An emergency access invitation.
    EmergencyInvite,
    /// The read-only emergency copy.
    EmergencyCopy,
    /// A device registry entry (device-management.md).
    Device,
    /// A device revocation request.
    DeviceRevoke,
    /// A decision that resolves a revocation or dispute.
    DeviceDecision,
    /// A sharing identity succession.
    IdentitySuccession,
    /// A signal: panic lock, travel restore, revocation notice (panic-lock.md).
    Signal,
    /// An activity log segment (activity-log.md).
    Log,
    /// A locked-time activity log note.
    LogPending,
    /// A travel collection record (travel-mode.md).
    TravelCollection,
    /// A travel mode state change.
    Travel,
    /// An approval of a travel device.
    TravelApproval,
    /// A travel restore.
    TravelRestore,
}

impl SignContext {
    /// The context string signed with the message.
    pub fn as_bytes(self) -> &'static [u8] {
        match self {
            SignContext::Share => b"secret-vault/share/v1",
            SignContext::ShareReturn => b"secret-vault/share-return/v1",
            SignContext::Emergency => b"secret-vault/emergency/v1",
            SignContext::EmergencyInvite => b"secret-vault/emergency-invite/v1",
            SignContext::EmergencyCopy => b"secret-vault/emergency-copy/v1",
            SignContext::Device => b"secret-vault/device/v1",
            SignContext::DeviceRevoke => b"secret-vault/device-revoke/v1",
            SignContext::DeviceDecision => b"secret-vault/device-decision/v1",
            SignContext::IdentitySuccession => b"secret-vault/identity-succession/v1",
            SignContext::Signal => b"secret-vault/signal/v1",
            SignContext::Log => b"secret-vault/log/v1",
            SignContext::LogPending => b"secret-vault/log-pending/v1",
            SignContext::TravelCollection => b"secret-vault/travel-collection/v1",
            SignContext::Travel => b"secret-vault/travel/v1",
            SignContext::TravelApproval => b"secret-vault/travel-approval/v1",
            SignContext::TravelRestore => b"secret-vault/travel-restore/v1",
        }
    }

    /// Every context, for tests and documentation checks.
    pub const ALL: [SignContext; 16] = [
        SignContext::Share,
        SignContext::ShareReturn,
        SignContext::Emergency,
        SignContext::EmergencyInvite,
        SignContext::EmergencyCopy,
        SignContext::Device,
        SignContext::DeviceRevoke,
        SignContext::DeviceDecision,
        SignContext::IdentitySuccession,
        SignContext::Signal,
        SignContext::Log,
        SignContext::LogPending,
        SignContext::TravelCollection,
        SignContext::Travel,
        SignContext::TravelApproval,
        SignContext::TravelRestore,
    ];
}

/// The ML-DSA-65 key pair from its 32-byte seed (xi).
pub(crate) fn mldsa_key_pair(xi: &[u8; 32]) -> ml_dsa::KeyPair<MlDsa65> {
    MlDsa65::key_gen_internal(&ml_dsa::B32::from(*xi))
}

/// The encoded ML-DSA-65 verifying key of a key pair.
pub(crate) fn mldsa_public(kp: &ml_dsa::KeyPair<MlDsa65>) -> Vec<u8> {
    kp.verifying_key().encode().to_vec()
}

/// Sign `msg` for `context` with both keys: ML-DSA-65 then Ed25519, over the
/// same domain-separated message. Shared by sharing identities and release
/// keys (crate::release).
pub(crate) fn hybrid_sign(
    mldsa: &ml_dsa::KeyPair<MlDsa65>,
    ed: &ed25519_dalek::SigningKey,
    context: &[u8],
    msg: &[u8],
) -> Result<Vec<u8>, Error> {
    let m = signed_message(context, msg);
    let pq = mldsa
        .signing_key()
        .sign_deterministic(&m, context)
        .map_err(|_| Error::Malformed)?;
    let mut sig = pq.encode().to_vec();
    sig.extend_from_slice(&ed.sign(&m).to_bytes());
    Ok(sig)
}

/// Check a [`hybrid_sign`] signature: both halves must verify.
pub(crate) fn hybrid_verify(
    mldsa: &[u8],
    ed25519: &[u8; 32],
    context: &[u8],
    msg: &[u8],
    sig: &[u8],
) -> bool {
    if sig.len() != SIGNATURE_LEN || mldsa.len() != MLDSA_VK_LEN {
        return false;
    }
    let m = signed_message(context, msg);
    let Ok(vk_bytes) = EncodedVerifyingKey::<MlDsa65>::try_from(mldsa) else {
        return false;
    };
    let vk = ml_dsa::VerifyingKey::<MlDsa65>::decode(&vk_bytes);
    let Ok(sig_pq) = EncodedSignature::<MlDsa65>::try_from(&sig[..MLDSA_SIG_LEN]) else {
        return false;
    };
    let Some(sig_pq) = Signature::<MlDsa65>::decode(&sig_pq) else {
        return false;
    };
    if !vk.verify_with_context(&m, context, &sig_pq) {
        return false;
    }
    let Ok(ed) = ed25519_dalek::VerifyingKey::from_bytes(ed25519) else {
        return false;
    };
    let ed_sig =
        ed25519_dalek::Signature::from_bytes(sig[MLDSA_SIG_LEN..].try_into().expect("64 bytes"));
    ed.verify_strict(&m, &ed_sig).is_ok() && ed.verify(&m, &ed_sig).is_ok()
}

fn signed_message(context: &[u8], msg: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(16 + context.len() + msg.len());
    m.extend_from_slice(b"vault/signed/v1");
    m.extend_from_slice(&(context.len() as u16).to_le_bytes());
    m.extend_from_slice(context);
    m.extend_from_slice(msg);
    m
}

impl PublicIdentity {
    /// Check the key lengths and that the X-Wing key is well formed.
    pub fn check(&self) -> Result<(), Error> {
        xwing::check_public_key(&self.kem)?;
        if self.mldsa.len() != MLDSA_VK_LEN {
            return Err(Error::Malformed);
        }
        ed25519_dalek::VerifyingKey::from_bytes(&self.ed25519).map_err(|_| Error::Malformed)?;
        Ok(())
    }

    /// SHA-256 over the encoded public identity: what slots and member lists
    /// name a person by.
    pub fn fingerprint(&self) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"vault/identity-fp/v1");
        h.update(format::encode(self));
        h.finalize().into()
    }

    /// Six groups of four digits that two people read to each other to be
    /// sure they have each other's real key (like a safety number).
    pub fn safety_code(&self) -> String {
        safety_code(&self.fingerprint())
    }

    /// The encoded public identity.
    pub fn to_bytes(&self) -> Vec<u8> {
        format::encode(self)
    }

    /// Decode and check a public identity.
    pub fn from_bytes(bytes: &[u8]) -> Result<PublicIdentity, Error> {
        let p: PublicIdentity = format::decode_canonical(bytes)?;
        p.check()?;
        Ok(p)
    }

    /// Verify a signature made with [`Identity::sign`] for `context`.
    pub(crate) fn verify(&self, context: &[u8], msg: &[u8], sig: &[u8]) -> bool {
        hybrid_verify(&self.mldsa, &self.ed25519, context, msg, sig)
    }

    /// Verify a signature made with [`Identity::sign_for`]: both the
    /// ML-DSA-65 and the Ed25519 half must verify for this context.
    pub fn verify_for(&self, context: SignContext, msg: &[u8], sig: &[u8]) -> bool {
        self.verify(context.as_bytes(), msg, sig)
    }
}

/// Six groups of four digits from a fingerprint.
pub fn safety_code(fp: &[u8; 32]) -> String {
    (0..6)
        .map(|i| {
            let n = u32::from_le_bytes(fp[i * 4..i * 4 + 4].try_into().unwrap()) % 10_000;
            format!("{n:04}")
        })
        .collect::<Vec<_>>()
        .join(" ")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_verify_and_tamper() {
        let a = Identity::from_seed([3; 32]);
        let b = Identity::from_seed([4; 32]);
        let pa = a.public();
        pa.check().unwrap();
        assert_eq!(PublicIdentity::from_bytes(&pa.to_bytes()).unwrap(), pa);
        let sig = a.sign(b"test", b"hello").unwrap();
        assert_eq!(sig.len(), SIGNATURE_LEN);
        assert!(pa.verify(b"test", b"hello", &sig));
        assert!(!pa.verify(b"other", b"hello", &sig));
        assert!(!pa.verify(b"test", b"hellO", &sig));
        assert!(!b.public().verify(b"test", b"hello", &sig));
        // Both halves must verify.
        let mut half = sig.clone();
        half[SIGNATURE_LEN - 1] ^= 1;
        assert!(!pa.verify(b"test", b"hello", &half));
        let mut half = sig.clone();
        half[10] ^= 1;
        assert!(!pa.verify(b"test", b"hello", &half));
        assert_ne!(pa.fingerprint(), b.public().fingerprint());
        assert_eq!(pa.safety_code().len(), 6 * 4 + 5);
    }

    #[test]
    fn sign_context_allow_list() {
        let a = Identity::from_seed([5; 32]);
        let pa = a.public();
        let mut seen = std::collections::BTreeSet::new();
        for c in SignContext::ALL {
            let b = c.as_bytes();
            assert!(b.starts_with(b"secret-vault/") && b.ends_with(b"/v1"));
            assert!(seen.insert(b), "duplicate context");
            // Never the member-list context: wrappers cannot forge one.
            assert_ne!(b, crate::collection::SIGN_CONTEXT);
        }
        let sig = a.sign_for(SignContext::Signal, b"m").unwrap();
        assert!(pa.verify_for(SignContext::Signal, b"m", &sig));
        for c in SignContext::ALL {
            if c != SignContext::Signal {
                assert!(!pa.verify_for(c, b"m", &sig), "{c:?}");
            }
        }
        assert!(!pa.verify(crate::collection::SIGN_CONTEXT, b"m", &sig));
        // The identity opens boxes sealed to its public X-Wing key.
        let bind = crate::xbox::Bind {
            recipient_fp: pa.fingerprint(),
            ids: &[],
        };
        let p = crate::xbox::Purpose::ShareWrap;
        let b = crate::xbox::seal(
            &mut crate::tests::TestRng(9),
            &pa.kem,
            p,
            &bind,
            b"",
            b"s",
            None,
        )
        .unwrap();
        assert_eq!(
            a.open_box(p, &bind, b"", &b, None).unwrap().as_slice(),
            b"s"
        );
        let other = Identity::from_seed([6; 32]);
        assert!(other.open_box(p, &bind, b"", &b, None).is_err());
    }

    #[test]
    fn single_half_signatures_are_refused() {
        // A valid ML-DSA half joined to another key's valid Ed25519 half, and
        // the other way round, must both fail.
        let a = Identity::from_seed([6; 32]);
        let b = Identity::from_seed([7; 32]);
        let pa = a.public();
        let sa = a.sign_for(SignContext::Log, b"m").unwrap();
        let sb = b.sign_for(SignContext::Log, b"m").unwrap();
        let mut mix = sa[..MLDSA_SIG_LEN].to_vec();
        mix.extend_from_slice(&sb[MLDSA_SIG_LEN..]);
        assert!(!pa.verify_for(SignContext::Log, b"m", &mix));
        let mut mix = sb[..MLDSA_SIG_LEN].to_vec();
        mix.extend_from_slice(&sa[MLDSA_SIG_LEN..]);
        assert!(!pa.verify_for(SignContext::Log, b"m", &mix));
        // Wrong lengths.
        assert!(!pa.verify_for(SignContext::Log, b"m", &sa[..SIGNATURE_LEN - 1]));
        assert!(!pa.verify_for(SignContext::Log, b"m", &[]));
        let mut long = sa.clone();
        long.push(0);
        assert!(!pa.verify_for(SignContext::Log, b"m", &long));
        // Zeroed halves.
        let mut z = sa.clone();
        z[MLDSA_SIG_LEN..].fill(0);
        assert!(!pa.verify_for(SignContext::Log, b"m", &z));
        let mut z = sa.clone();
        z[..MLDSA_SIG_LEN].fill(0);
        assert!(!pa.verify_for(SignContext::Log, b"m", &z));
    }
}
