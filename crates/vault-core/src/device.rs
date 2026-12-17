//! Device keys (docs/design/device-management.md 3.1 and 3.2, design README
//! B3). Each installation has two 32-byte seeds:
//!
//! - the **device key** (X-Wing + ML-DSA-65 + Ed25519): signs registry
//!   records, revocations, activity log segments and travel messages, and
//!   receives travel collection keys. Kept sealed under the vault key (and a
//!   hardware secret where there is one), so it is only usable while the
//!   vault is unlocked;
//! - the **standby key** (ML-DSA-65 + Ed25519 only): usable while locked,
//!   and may only sign panic signals and locked-time log notes.
//!
//! Both reuse the sharing identity's derivation with their own prefixes, so a
//! device key can never equal a sharing identity or another kind of key, and
//! their fingerprints use their own labels.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use crate::Error;
use crate::crypto::{self, NONCE_LEN, OpenError};
use crate::format;
use crate::identity::{self, SignContext};
use crate::rng::{self, SecureRandom};
use crate::secret::{HwKey, Key};
use crate::vault::Vault;
use crate::xbox;
use crate::xwing::{self, XWingSecret};

const DEVICE_PREFIX: &[u8] = b"vault/device/v1/";
const STANDBY_PREFIX: &[u8] = b"vault/standby/v1/";
const DEVICE_MAGIC: &[u8; 8] = b"VDKEY\0\0\x01";
const STANDBY_MAGIC: &[u8; 8] = b"VSKEY\0\0\x01";
/// Largest hardware blob a sealed seed file may carry (a TPM object or an
/// enclave key reference).
pub const MAX_HW_BLOB: usize = 4096;

/// What protects a sealed seed file besides the vault key (3.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum HwKind {
    /// Nothing: the file mode and `vaultd`'s own user.
    None = 0,
    /// A TPM sealed object (Linux, Windows).
    Tpm = 1,
    /// The Mac Secure Enclave.
    SecureEnclave = 2,
    /// The Android Keystore.
    AndroidKeystore = 3,
    /// The iOS Keychain, this device only.
    IosKeychain = 4,
}

impl HwKind {
    /// The kind for its byte in a key file; unknown bytes are refused.
    pub fn from_u8(b: u8) -> Result<HwKind, Error> {
        Ok(match b {
            0 => HwKind::None,
            1 => HwKind::Tpm,
            2 => HwKind::SecureEnclave,
            3 => HwKind::AndroidKeystore,
            4 => HwKind::IosKeychain,
            _ => return Err(Error::Unsupported),
        })
    }
}

/// The signal frame's key byte (panic-lock.md 3.1: offset 49, after the
/// "VSIGNAL\x01" magic and the kind at 48), or `None` if `msg` is not a
/// signal frame. A signal names the key that must sign it, so a standby key
/// signs and verifies only frames that say "standby, panic", and a device key
/// only frames that say "device" with a device-key kind.
fn signal_frame(msg: &[u8]) -> Option<(u8, u8)> {
    (msg.len() >= 56 && &msg[..8] == b"VSIGNAL\x01").then(|| (msg[48], msg[49]))
}

/// What a device key may sign: registry records, revocations, decisions,
/// activity log segments, travel messages, and device-key signals (travel
/// restore, revocation notice). Never what only a sharing identity signs.
fn device_may_sign(context: SignContext, msg: &[u8]) -> bool {
    match context {
        SignContext::Device
        | SignContext::DeviceRevoke
        | SignContext::DeviceDecision
        | SignContext::Log
        | SignContext::TravelCollection
        | SignContext::Travel
        | SignContext::TravelApproval
        | SignContext::TravelRestore => true,
        SignContext::Signal => matches!(signal_frame(msg), Some((2 | 3, 2))),
        _ => false,
    }
}

/// What a standby key may sign: panic signals and locked-time log notes.
fn standby_may_sign(context: SignContext, msg: &[u8]) -> bool {
    match context {
        SignContext::LogPending => true,
        SignContext::Signal => signal_frame(msg) == Some((1, 1)),
        _ => false,
    }
}

fn part(seed: &[u8; 32], prefix: &[u8], name: &[u8]) -> Zeroizing<[u8; 32]> {
    let k = crypto::hkdf(seed, None, &[prefix, name]);
    Zeroizing::new(*k.as_bytes())
}

fn ed25519(seed: &[u8; 32], prefix: &[u8]) -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&part(seed, prefix, b"ed25519"))
}

fn mldsa(seed: &[u8; 32], prefix: &[u8]) -> ml_dsa::KeyPair<ml_dsa::MlDsa65> {
    identity::mldsa_key_pair(&part(seed, prefix, b"mldsa"))
}

/// A device key: only while the vault is unlocked.
pub struct DeviceKey {
    seed: Zeroizing<[u8; 32]>,
}

/// The public half of a [`DeviceKey`], published in the device registry.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DevicePublic {
    /// X-Wing encapsulation key, 1216 bytes.
    pub kem: Vec<u8>,
    /// ML-DSA-65 verifying key, 1952 bytes.
    pub mldsa: Vec<u8>,
    /// Ed25519 verifying key.
    pub ed25519: [u8; 32],
}

/// A standby key: usable while locked, for panic signals and locked-time
/// log notes only.
pub struct StandbyKey {
    seed: Zeroizing<[u8; 32]>,
}

/// The public half of a [`StandbyKey`].
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct StandbyPublic {
    /// ML-DSA-65 verifying key, 1952 bytes.
    pub mldsa: Vec<u8>,
    /// Ed25519 verifying key.
    pub ed25519: [u8; 32],
}

impl DeviceKey {
    /// A new random device key.
    pub fn generate(rng: &mut dyn SecureRandom) -> Result<DeviceKey, Error> {
        Ok(DeviceKey::from_seed(rng::zarray(rng)?))
    }

    pub(crate) fn from_seed(seed: Zeroizing<[u8; 32]>) -> DeviceKey {
        DeviceKey { seed }
    }

    pub(crate) fn kem(&self) -> XWingSecret {
        let p = part(&self.seed, DEVICE_PREFIX, b"kem");
        XWingSecret::from_seed(*p)
    }

    /// The public half.
    pub fn public(&self) -> DevicePublic {
        DevicePublic {
            kem: self.kem().public_key(),
            mldsa: identity::mldsa_public(&mldsa(&self.seed, DEVICE_PREFIX)),
            ed25519: ed25519(&self.seed, DEVICE_PREFIX)
                .verifying_key()
                .to_bytes(),
        }
    }

    /// Sign for `context`: registry, revocation, decision, log, travel and
    /// device-key signal messages only (never panics, locked-time notes or
    /// what a sharing identity signs).
    pub fn sign_for(&self, context: SignContext, msg: &[u8]) -> Result<Vec<u8>, Error> {
        if !device_may_sign(context, msg) {
            return Err(Error::Unsupported);
        }
        identity::hybrid_sign(
            &mldsa(&self.seed, DEVICE_PREFIX),
            &ed25519(&self.seed, DEVICE_PREFIX),
            context.as_bytes(),
            msg,
        )
    }

    /// A secret only this device holds, mixed into the activity log mirror
    /// key (`vault/device/v1/log-mirror`), so the vault key alone does not
    /// open the mirror.
    pub(crate) fn log_mirror_secret(&self) -> Zeroizing<[u8; 32]> {
        part(&self.seed, DEVICE_PREFIX, b"log-mirror")
    }

    /// Open an X-Wing box sealed to this device's public `kem` key.
    pub fn open_box(
        &self,
        purpose: xbox::Purpose,
        bind: &xbox::Bind<'_>,
        aad: &[u8],
        boxed: &[u8],
        extra: Option<&[u8; 32]>,
    ) -> Result<vault_secmem::SecretVec, Error> {
        xbox::open(&self.kem(), purpose, bind, aad, boxed, extra)
    }
}

impl StandbyKey {
    /// A new random standby key.
    pub fn generate(rng: &mut dyn SecureRandom) -> Result<StandbyKey, Error> {
        Ok(StandbyKey {
            seed: rng::zarray(rng)?,
        })
    }

    /// The public half.
    pub fn public(&self) -> StandbyPublic {
        StandbyPublic {
            mldsa: identity::mldsa_public(&mldsa(&self.seed, STANDBY_PREFIX)),
            ed25519: ed25519(&self.seed, STANDBY_PREFIX)
                .verifying_key()
                .to_bytes(),
        }
    }

    /// Sign a panic signal (a signal frame of kind 1 naming the standby key)
    /// or a locked-time log note. Everything else is refused: a standby key may be readable from a powered-off device, so
    /// it must never be able to sign anything that changes trust
    /// (panic-lock.md 3.1, finding 18 of the design review).
    pub fn sign_for(&self, context: SignContext, msg: &[u8]) -> Result<Vec<u8>, Error> {
        if !standby_may_sign(context, msg) {
            return Err(Error::Unsupported);
        }
        identity::hybrid_sign(
            &mldsa(&self.seed, STANDBY_PREFIX),
            &ed25519(&self.seed, STANDBY_PREFIX),
            context.as_bytes(),
            msg,
        )
    }
}

impl DevicePublic {
    /// Check the key lengths and that the X-Wing key is well formed.
    pub fn check(&self) -> Result<(), Error> {
        xwing::check_public_key(&self.kem)?;
        check_sig_keys(&self.mldsa, &self.ed25519)
    }

    /// `SHA-256("vault/device-fp/v1" || postcard(self))`.
    pub fn fingerprint(&self) -> [u8; 32] {
        fp(b"vault/device-fp/v1", &format::encode(self))
    }

    /// The encoded public key.
    pub fn to_bytes(&self) -> Vec<u8> {
        format::encode(self)
    }

    /// Decode and check.
    pub fn from_bytes(bytes: &[u8]) -> Result<DevicePublic, Error> {
        let p: DevicePublic = format::decode_canonical(bytes)?;
        p.check()?;
        Ok(p)
    }

    /// Verify a signature made with [`DeviceKey::sign_for`].
    pub fn verify_for(&self, context: SignContext, msg: &[u8], sig: &[u8]) -> bool {
        device_may_sign(context, msg)
            && identity::hybrid_verify(&self.mldsa, &self.ed25519, context.as_bytes(), msg, sig)
    }
}

impl StandbyPublic {
    /// Check the key lengths.
    pub fn check(&self) -> Result<(), Error> {
        check_sig_keys(&self.mldsa, &self.ed25519)
    }

    /// `SHA-256("vault/standby-fp/v1" || postcard(self))`.
    pub fn fingerprint(&self) -> [u8; 32] {
        fp(b"vault/standby-fp/v1", &format::encode(self))
    }

    /// The encoded public key.
    pub fn to_bytes(&self) -> Vec<u8> {
        format::encode(self)
    }

    /// Decode and check.
    pub fn from_bytes(bytes: &[u8]) -> Result<StandbyPublic, Error> {
        let p: StandbyPublic = format::decode_canonical(bytes)?;
        p.check()?;
        Ok(p)
    }

    /// Verify a signature made with [`StandbyKey::sign_for`]; only panic
    /// signals and locked-time notes ever verify.
    pub fn verify_for(&self, context: SignContext, msg: &[u8], sig: &[u8]) -> bool {
        standby_may_sign(context, msg)
            && identity::hybrid_verify(&self.mldsa, &self.ed25519, context.as_bytes(), msg, sig)
    }
}

fn check_sig_keys(mldsa: &[u8], ed: &[u8; 32]) -> Result<(), Error> {
    if mldsa.len() != identity::MLDSA_VK_LEN {
        return Err(Error::Malformed);
    }
    ed25519_dalek::VerifyingKey::from_bytes(ed).map_err(|_| Error::Malformed)?;
    Ok(())
}

fn fp(label: &[u8], body: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(label);
    h.update(body);
    h.finalize().into()
}

/// The fixed part of a sealed seed file before `hw_blob`, then the blob.
fn header(
    magic: &[u8; 8],
    vault_id: Option<&[u8; 16]>,
    device_id: u64,
    kind: HwKind,
    hw_blob: &[u8],
) -> Result<Vec<u8>, Error> {
    if hw_blob.len() > MAX_HW_BLOB || (kind == HwKind::None) != hw_blob.is_empty() {
        return Err(Error::Malformed);
    }
    let mut v = Vec::with_capacity(64 + hw_blob.len());
    v.extend_from_slice(magic);
    if let Some(id) = vault_id {
        v.extend_from_slice(id);
    }
    v.extend_from_slice(&device_id.to_le_bytes());
    v.push(kind as u8);
    v.extend_from_slice(&(hw_blob.len() as u16).to_le_bytes());
    v.extend_from_slice(hw_blob);
    Ok(v)
}

/// What a sealed seed file says about itself before it is opened, so the
/// caller can unseal the hardware part first. The file's claimed `hw_kind`
/// is not trusted: the open functions take the expected kind separately.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SealedSeedInfo {
    /// The vault it belongs to (device key files only).
    pub vault_id: Option<[u8; 16]>,
    /// The device it belongs to.
    pub device_id: u64,
    /// What else protects it.
    pub hw_kind: HwKind,
    /// The hardware's blob, to unseal `hw_secret` with.
    pub hw_blob: Vec<u8>,
}

struct Parsed<'a> {
    info: SealedSeedInfo,
    aad: &'a [u8],
    nonce: [u8; NONCE_LEN],
    commit: [u8; 32],
    ciphertext: &'a [u8],
}

fn parse<'a>(magic: &[u8; 8], with_vault: bool, bytes: &'a [u8]) -> Result<Parsed<'a>, Error> {
    let fixed = 8 + if with_vault { 16 } else { 0 } + 8 + 1 + 2;
    if bytes.len() < fixed || &bytes[..8] != magic {
        return Err(Error::Malformed);
    }
    let mut at = 8;
    let vault_id = if with_vault {
        at += 16;
        Some(bytes[8..24].try_into().expect("16 bytes"))
    } else {
        None
    };
    let device_id = u64::from_le_bytes(bytes[at..at + 8].try_into().expect("8 bytes"));
    let kind = HwKind::from_u8(bytes[at + 8])?;
    let blob_len = u16::from_le_bytes(bytes[at + 9..at + 11].try_into().expect("2 bytes")) as usize;
    at += 11;
    if blob_len > MAX_HW_BLOB || (kind == HwKind::None) != (blob_len == 0) {
        return Err(Error::Malformed);
    }
    // nonce, commit and the 32-byte seed plus its tag.
    if bytes.len() != at + blob_len + NONCE_LEN + 32 + 48 {
        return Err(Error::Malformed);
    }
    let hw_blob = bytes[at..at + blob_len].to_vec();
    at += blob_len;
    let aad = &bytes[..at];
    let nonce = bytes[at..at + NONCE_LEN].try_into().expect("24 bytes");
    let commit = bytes[at + NONCE_LEN..at + NONCE_LEN + 32]
        .try_into()
        .expect("32 bytes");
    Ok(Parsed {
        info: SealedSeedInfo {
            vault_id,
            device_id,
            hw_kind: kind,
            hw_blob,
        },
        aad,
        nonce,
        commit,
        ciphertext: &bytes[at + NONCE_LEN + 32..],
    })
}

/// Read what a `device-key` file says about itself.
pub fn device_seed_info(bytes: &[u8]) -> Result<SealedSeedInfo, Error> {
    Ok(parse(DEVICE_MAGIC, true, bytes)?.info)
}

/// Read what a `standby-key` file says about itself.
pub fn standby_seed_info(bytes: &[u8]) -> Result<SealedSeedInfo, Error> {
    Ok(parse(STANDBY_MAGIC, false, bytes)?.info)
}

fn hw_ikm(kind: HwKind, hw_secret: Option<&HwKey>) -> Result<Zeroizing<[u8; 32]>, Error> {
    match (kind, hw_secret) {
        (HwKind::None, None) => Ok(Zeroizing::new([0; 32])),
        (HwKind::None, Some(_)) | (_, None) => Err(Error::FactorMismatch),
        (_, Some(k)) => Ok(Zeroizing::new(*k.as_bytes())),
    }
}

fn seal_seed(
    rng: &mut dyn SecureRandom,
    head: Vec<u8>,
    key: &Key,
    seed: &[u8; 32],
) -> Result<Vec<u8>, Error> {
    let s = crypto::seal(rng, key, &head, seed)?;
    let mut out = head;
    out.extend_from_slice(&s.nonce);
    out.extend_from_slice(&s.commit);
    out.extend_from_slice(&s.ciphertext);
    Ok(out)
}

fn open_seed(p: &Parsed<'_>, key: &Key) -> Result<Zeroizing<[u8; 32]>, Error> {
    let pt = crypto::open(key, &p.nonce, &p.commit, p.ciphertext, p.aad).map_err(|e| match e {
        OpenError::WrongKey => Error::WrongFactor,
        OpenError::Corrupt => Error::CorruptSlot,
    })?;
    let mut out = Zeroizing::new([0u8; 32]);
    if pt.len() != 32 {
        return Err(Error::Malformed);
    }
    out.copy_from_slice(pt.as_slice());
    Ok(out)
}

impl Vault {
    fn device_wrap_key(&self, device_id: u64, hw: &[u8; 32]) -> Key {
        let mut ikm = Zeroizing::new([0u8; 64]);
        ikm[..32].copy_from_slice(self.vault_key.as_bytes());
        ikm[32..].copy_from_slice(hw);
        crypto::hkdf(
            ikm.as_ref(),
            Some(&self.vault_id),
            &[b"vault/device-seed-wrap/v1", &device_id.to_le_bytes()],
        )
    }

    /// Seal a device key into a `device-key` file (device-management.md
    /// 3.2) under this vault's key and, unless `hw_kind` is
    /// [`HwKind::None`], the hardware secret `hw_secret` that `hw_blob`
    /// unseals.
    pub fn seal_device_key(
        &self,
        rng: &mut dyn SecureRandom,
        key: &DeviceKey,
        device_id: u64,
        hw_kind: HwKind,
        hw_blob: &[u8],
        hw_secret: Option<&HwKey>,
    ) -> Result<Vec<u8>, Error> {
        let hw = hw_ikm(hw_kind, hw_secret)?;
        let head = header(
            DEVICE_MAGIC,
            Some(&self.vault_id),
            device_id,
            hw_kind,
            hw_blob,
        )?;
        seal_seed(rng, head, &self.device_wrap_key(device_id, &hw), &key.seed)
    }

    /// Open a `device-key` file made for this vault and `device_id`. A file
    /// from another vault, another device, an older vault key (after a
    /// revoke; re-seal it with the new key while both are at hand) or with
    /// the wrong hardware secret is refused. `expect` is the protection this
    /// device uses, from its own configuration, never from the file: a file
    /// that claims less (for example a TPM-sealed file swapped for one with
    /// no hardware part) is refused.
    pub fn open_device_key(
        &self,
        bytes: &[u8],
        device_id: u64,
        expect: HwKind,
        hw_secret: Option<&HwKey>,
    ) -> Result<DeviceKey, Error> {
        let p = parse(DEVICE_MAGIC, true, bytes)?;
        if p.info.hw_kind != expect {
            return Err(Error::FactorMismatch);
        }
        if p.info.vault_id != Some(self.vault_id) {
            return Err(Error::DifferentVault);
        }
        if p.info.device_id != device_id {
            return Err(Error::Malformed);
        }
        let hw = hw_ikm(p.info.hw_kind, hw_secret)?;
        let seed = open_seed(&p, &self.device_wrap_key(device_id, &hw))?;
        Ok(DeviceKey { seed })
    }
}

fn standby_wrap_key(device_id: u64, hw: &[u8; 32]) -> Key {
    crypto::hkdf(
        hw,
        Some(&device_id.to_le_bytes()),
        &[b"vault/standby-seal/v1"],
    )
}

/// Seal a standby key into a `standby-key` file (3.2). With
/// [`HwKind::None`] this only binds the file to its device id: the
/// protection is the file mode and `vaultd`'s own user.
pub fn seal_standby_key(
    rng: &mut dyn SecureRandom,
    key: &StandbyKey,
    device_id: u64,
    hw_kind: HwKind,
    hw_blob: &[u8],
    hw_secret: Option<&HwKey>,
) -> Result<Vec<u8>, Error> {
    let hw = hw_ikm(hw_kind, hw_secret)?;
    let head = header(STANDBY_MAGIC, None, device_id, hw_kind, hw_blob)?;
    seal_seed(rng, head, &standby_wrap_key(device_id, &hw), &key.seed)
}

/// Open a `standby-key` file for `device_id`, protected as `expect` says
/// (from this device's configuration, never from the file).
pub fn open_standby_key(
    bytes: &[u8],
    device_id: u64,
    expect: HwKind,
    hw_secret: Option<&HwKey>,
) -> Result<StandbyKey, Error> {
    let p = parse(STANDBY_MAGIC, false, bytes)?;
    if p.info.hw_kind != expect {
        return Err(Error::FactorMismatch);
    }
    if p.info.device_id != device_id {
        return Err(Error::Malformed);
    }
    let hw = hw_ikm(p.info.hw_kind, hw_secret)?;
    let seed = open_seed(&p, &standby_wrap_key(device_id, &hw))?;
    Ok(StandbyKey { seed })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::identity::Identity;
    use crate::tests::TestRng;
    use crate::{Factor, KdfCost, Unlock};

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    /// A value that differs per run and per call; no constant is used as a
    /// password.
    fn sample() -> String {
        use std::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(0);
        format!(
            "sample-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )
    }

    fn vault(rng: &mut TestRng) -> (Vault, crate::SlotId, String) {
        let mut v = Vault::new(rng).unwrap();
        let pw = sample();
        let s = v
            .add_password_slot(rng, Factor::PasswordOnly, KdfCost::MINIMUM, &pw, None, "p")
            .unwrap();
        (v, s, pw)
    }

    #[test]
    fn keys_are_separate_from_identities_and_each_other() {
        let seed = [42u8; 32];
        let d = DeviceKey::from_seed(Zeroizing::new(seed));
        let s = StandbyKey {
            seed: Zeroizing::new(seed),
        };
        let i = Identity::from_seed(seed).public();
        let dp = d.public();
        let sp = s.public();
        dp.check().unwrap();
        sp.check().unwrap();
        assert_ne!(dp.kem, i.kem);
        assert_ne!(dp.mldsa, i.mldsa);
        assert_ne!(dp.ed25519, i.ed25519);
        assert_ne!(dp.mldsa, sp.mldsa);
        assert_ne!(dp.ed25519, sp.ed25519);
        assert_ne!(dp.fingerprint(), i.fingerprint());
        // Same shape as a public identity, but another fingerprint label.
        assert_ne!(
            dp.fingerprint(),
            fp(b"vault/identity-fp/v1", &format::encode(&dp))
        );
        assert_eq!(DevicePublic::from_bytes(&dp.to_bytes()).unwrap(), dp);
        assert_eq!(StandbyPublic::from_bytes(&sp.to_bytes()).unwrap(), sp);
        assert!(StandbyPublic::from_bytes(&dp.to_bytes()).is_err());
    }

    /// Pinned: a change here is a change of every device's keys.
    #[test]
    fn known_answers() {
        let d = DeviceKey::from_seed(Zeroizing::new([1; 32])).public();
        let s = StandbyKey {
            seed: Zeroizing::new([2; 32]),
        }
        .public();
        assert_eq!(hex(&d.fingerprint()), DEVICE_FP);
        assert_eq!(hex(&s.fingerprint()), STANDBY_FP);
        // Deterministic ML-DSA and Ed25519: the signature is fixed too.
        let sig = DeviceKey::from_seed(Zeroizing::new([1; 32]))
            .sign_for(SignContext::Device, b"record")
            .unwrap();
        assert_eq!(hex(&Sha256::digest(&sig)), DEVICE_SIG_SHA256);
    }

    const DEVICE_FP: &str = "ec372566674bfd798c23dd80a4450cc54a8d19bb893627519ecbda783cf1a27b";
    const STANDBY_FP: &str = "dc20d7fb9d2af4abcdbb254d395d7128cff3f59ffd6cc0646d0778ae866bb9f8";
    const DEVICE_SIG_SHA256: &str =
        "b3e302a4110715a90fa0dfdc12a06e64a186df412b62ca87184369b0dcee5ffe";

    fn frame(kind: u8, key: u8) -> Vec<u8> {
        let mut f = b"VSIGNAL\x01".to_vec();
        f.resize(56, 0);
        f[48] = kind;
        f[49] = key;
        f
    }

    #[test]
    fn contexts_are_limited() {
        let d = DeviceKey::from_seed(Zeroizing::new([3; 32]));
        let s = StandbyKey {
            seed: Zeroizing::new([4; 32]),
        };
        let (dp, sp) = (d.public(), s.public());
        let device_ok = [
            SignContext::Device,
            SignContext::DeviceRevoke,
            SignContext::DeviceDecision,
            SignContext::Log,
            SignContext::TravelCollection,
            SignContext::Travel,
            SignContext::TravelApproval,
            SignContext::TravelRestore,
        ];
        for c in SignContext::ALL {
            let ds = d.sign_for(c, b"m");
            let ss = s.sign_for(c, b"m");
            // Identity-only contexts (shares, emergency, succession) are
            // never signed by device keys; plain bytes are never a signal.
            assert_eq!(ds.is_ok(), device_ok.contains(&c), "{c:?}");
            assert_eq!(ss.is_ok(), c == SignContext::LogPending, "{c:?}");
            if let Ok(sig) = ds {
                assert!(dp.verify_for(c, b"m", &sig));
                assert!(!sp.verify_for(c, b"m", &sig));
            }
            if let Ok(sig) = ss {
                assert!(sp.verify_for(c, b"m", &sig));
                assert!(!dp.verify_for(c, b"m", &sig));
            }
        }
        // Signals: the standby key signs only "kind 1, standby" frames, the
        // device key only kinds 2 and 3 with the device key byte.
        for kind in 0..=4u8 {
            for key in 0..=3u8 {
                let f = frame(kind, key);
                let standby = kind == 1 && key == 1;
                let device = (kind == 2 || kind == 3) && key == 2;
                assert_eq!(s.sign_for(SignContext::Signal, &f).is_ok(), standby);
                assert_eq!(d.sign_for(SignContext::Signal, &f).is_ok(), device);
            }
        }
        // A standby key cannot make a travel restore or revocation notice,
        // and one made by hand with its raw keys does not verify as one.
        let restore = frame(2, 2);
        let forged = identity::hybrid_sign(
            &mldsa(&s.seed, STANDBY_PREFIX),
            &ed25519(&s.seed, STANDBY_PREFIX),
            SignContext::Signal.as_bytes(),
            &restore,
        )
        .unwrap();
        assert!(!sp.verify_for(SignContext::Signal, &restore, &forged));
        let mut relabelled = restore.clone();
        relabelled[49] = 1;
        assert!(!sp.verify_for(SignContext::Signal, &relabelled, &forged));
        let panic = frame(1, 1);
        let sig = s.sign_for(SignContext::Signal, &panic).unwrap();
        assert!(sp.verify_for(SignContext::Signal, &panic, &sig));
        assert!(!dp.verify_for(SignContext::Signal, &panic, &sig));
        // The standby signature is pinned too.
        assert_eq!(hex(&Sha256::digest(&sig)), STANDBY_SIG_SHA256);
    }

    const STANDBY_SIG_SHA256: &str =
        "94e69ffb28e546e98b6ba9e9c5b00a76dc37ca923b11419e9823021e1e427aa5";

    #[test]
    fn downgraded_files_are_refused() {
        let mut rng = TestRng(40);
        let (v, _, _) = vault(&mut rng);
        let s = StandbyKey::generate(&mut rng).unwrap();
        let hw = HwKey::new([1; 32]);
        // A None-kind file, opened by a device that expects hardware, or
        // given a hardware secret, is refused.
        let plain = seal_standby_key(&mut rng, &s, 3, HwKind::None, &[], None).unwrap();
        assert_eq!(
            open_standby_key(&plain, 3, HwKind::Tpm, Some(&hw)).err(),
            Some(Error::FactorMismatch)
        );
        assert_eq!(
            open_standby_key(&plain, 3, HwKind::None, Some(&hw)).err(),
            Some(Error::FactorMismatch)
        );
        let d = DeviceKey::generate(&mut rng).unwrap();
        let plain = v
            .seal_device_key(&mut rng, &d, 3, HwKind::None, &[], None)
            .unwrap();
        assert_eq!(
            v.open_device_key(&plain, 3, HwKind::Tpm, Some(&hw)).err(),
            Some(Error::FactorMismatch)
        );
        // A header with kind 0 and a blob, or a kind and no blob, does not
        // parse.
        let mut bad = plain.clone();
        bad[8 + 16 + 8] = 1;
        assert!(device_seed_info(&bad).is_err());
    }

    #[test]
    fn device_key_receives_boxes() {
        let d = DeviceKey::from_seed(Zeroizing::new([5; 32]));
        let dp = d.public();
        let bind = xbox::Bind {
            recipient_fp: dp.fingerprint(),
            ids: &[b"travel"],
        };
        let b = xbox::seal(
            &mut TestRng(1),
            &dp.kem,
            xbox::Purpose::TravelRestore,
            &bind,
            b"",
            b"key",
            None,
        )
        .unwrap();
        assert_eq!(
            d.open_box(xbox::Purpose::TravelRestore, &bind, b"", &b, None)
                .unwrap()
                .as_slice(),
            b"key"
        );
        let other = DeviceKey::from_seed(Zeroizing::new([6; 32]));
        assert!(
            other
                .open_box(xbox::Purpose::TravelRestore, &bind, b"", &b, None)
                .is_err()
        );
    }

    #[test]
    fn sealed_device_key_round_trip_and_hostile_files() {
        let mut rng = TestRng(10);
        let (v, _, _) = vault(&mut rng);
        let (other, _, _) = vault(&mut rng);
        let d = DeviceKey::generate(&mut rng).unwrap();
        let fpd = d.public().fingerprint();
        let f = v
            .seal_device_key(&mut rng, &d, 7, HwKind::None, &[], None)
            .unwrap();
        let info = device_seed_info(&f).unwrap();
        assert_eq!(info.vault_id, Some(v.vault_id()));
        assert_eq!((info.device_id, info.hw_kind), (7, HwKind::None));
        assert_eq!(
            v.open_device_key(&f, 7, HwKind::None, None)
                .unwrap()
                .public()
                .fingerprint(),
            fpd
        );

        // Another vault, another device id, an unexpected hardware secret.
        assert_eq!(
            other.open_device_key(&f, 7, HwKind::None, None).err(),
            Some(Error::DifferentVault)
        );
        assert!(v.open_device_key(&f, 8, HwKind::None, None).is_err());
        let hw = HwKey::new([9; 32]);
        assert_eq!(
            v.open_device_key(&f, 7, HwKind::Tpm, Some(&hw)).err(),
            Some(Error::FactorMismatch)
        );
        // Every byte matters.
        for i in 0..f.len() {
            let mut t = f.clone();
            t[i] ^= 1;
            assert!(
                v.open_device_key(&t, 7, HwKind::None, None).is_err(),
                "byte {i}"
            );
        }
        for n in [0, 8, 30, f.len() - 1] {
            assert!(v.open_device_key(&f[..n], 7, HwKind::None, None).is_err());
        }
        let mut long = f.clone();
        long.push(0);
        assert!(v.open_device_key(&long, 7, HwKind::None, None).is_err());
        // Not a standby file, and the reverse.
        assert!(open_standby_key(&f, 7, HwKind::None, None).is_err());

        // With hardware: the secret is required and must be right.
        let blob = b"tpm object";
        let f = v
            .seal_device_key(&mut rng, &d, 7, HwKind::Tpm, blob, Some(&hw))
            .unwrap();
        assert_eq!(device_seed_info(&f).unwrap().hw_blob, blob);
        assert_eq!(
            v.open_device_key(&f, 7, HwKind::None, None).err(),
            Some(Error::FactorMismatch)
        );
        assert_eq!(
            v.open_device_key(&f, 7, HwKind::Tpm, Some(&HwKey::new([8; 32])))
                .err(),
            Some(Error::WrongFactor)
        );
        assert_eq!(
            v.open_device_key(&f, 7, HwKind::Tpm, Some(&hw))
                .unwrap()
                .public()
                .fingerprint(),
            fpd
        );
        // Mismatched kind and blob are refused when sealing.
        assert!(
            v.seal_device_key(&mut rng, &d, 7, HwKind::Tpm, &[], Some(&hw))
                .is_err()
        );
        assert!(
            v.seal_device_key(&mut rng, &d, 7, HwKind::None, blob, None)
                .is_err()
        );
        assert!(
            v.seal_device_key(&mut rng, &d, 7, HwKind::Tpm, blob, None)
                .is_err()
        );
        let huge = vec![0u8; MAX_HW_BLOB + 1];
        assert!(
            v.seal_device_key(&mut rng, &d, 7, HwKind::Tpm, &huge, Some(&hw))
                .is_err()
        );
    }

    #[test]
    fn a_revoke_retires_the_old_device_key_file() {
        let mut rng = TestRng(20);
        let (mut v, slot, pw) = vault(&mut rng);
        let d = DeviceKey::generate(&mut rng).unwrap();
        let old = v
            .seal_device_key(&mut rng, &d, 1, HwKind::None, &[], None)
            .unwrap();
        let kept = v.open_device_key(&old, 1, HwKind::None, None).unwrap();
        v.revoke(
            &mut rng,
            &[(
                slot,
                Unlock::Password {
                    password: &pw,
                    hw_key: None,
                },
            )],
        )
        .unwrap();
        // The file sealed under the old vault key no longer opens...
        assert_eq!(
            v.open_device_key(&old, 1, HwKind::None, None).err(),
            Some(Error::WrongFactor)
        );
        // ...and is re-sealed with the key opened before the rotation.
        let new = v
            .seal_device_key(&mut rng, &kept, 1, HwKind::None, &[], None)
            .unwrap();
        assert_eq!(
            v.open_device_key(&new, 1, HwKind::None, None)
                .unwrap()
                .public(),
            d.public()
        );
    }

    #[test]
    fn sealed_standby_key() {
        let mut rng = TestRng(30);
        let s = StandbyKey::generate(&mut rng).unwrap();
        let f = seal_standby_key(&mut rng, &s, 3, HwKind::None, &[], None).unwrap();
        assert_eq!(standby_seed_info(&f).unwrap().vault_id, None);
        assert_eq!(
            open_standby_key(&f, 3, HwKind::None, None)
                .unwrap()
                .public(),
            s.public()
        );
        assert!(open_standby_key(&f, 4, HwKind::None, None).is_err());
        for i in 0..f.len() {
            let mut t = f.clone();
            t[i] ^= 1;
            assert!(
                open_standby_key(&t, 3, HwKind::None, None).is_err(),
                "byte {i}"
            );
        }
        let hw = HwKey::new([1; 32]);
        let f = seal_standby_key(
            &mut rng,
            &s,
            3,
            HwKind::AndroidKeystore,
            b"alias",
            Some(&hw),
        )
        .unwrap();
        assert!(open_standby_key(&f, 3, HwKind::None, None).is_err());
        assert!(
            open_standby_key(&f, 3, HwKind::AndroidKeystore, Some(&HwKey::new([2; 32]))).is_err()
        );
        assert_eq!(
            open_standby_key(&f, 3, HwKind::AndroidKeystore, Some(&hw))
                .unwrap()
                .public(),
            s.public()
        );
        // Unknown hardware kinds are refused, not guessed.
        let mut t = f.clone();
        t[8 + 8] = 9;
        assert_eq!(standby_seed_info(&t).err(), Some(Error::Unsupported));
    }
}
