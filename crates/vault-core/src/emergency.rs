//! Emergency access (docs/design/emergency-access.md, slice 1 of its plan).
//!
//! When the owner cannot act, a grantee opens a **read-only copy** of the
//! owner's vault: not keys, not slots, only what the copy builder lets
//! through. Two sealed structures carry it:
//!
//! - the **package** (4.2), one symmetric key (`copy_key`) and its context,
//!   sealed as an X-Wing box to the grantee with the release secret `R`
//!   mixed in (5.1), so it opens only with both;
//! - the **copy** (4.3), the whole vault snapshot, encrypted under
//!   `copy_key` and signed by the owner.
//!
//! The package is sealed with [`crate::xbox`] (`Purpose::EmergencyKey`,
//! `extra` = `R`). The copy builder is an allow-list: [`CopyItem`] is
//! written field by field, so nothing reaches the copy — no key, no slot,
//! no token, no identity seed, no sealed envelope, no reserved `Vault …`
//! field — except what is named here. Server state, the daemon flows and
//! the apps are later slices.

use core::fmt;
use serde::{Deserialize, Serialize};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::identity::{Identity, PublicIdentity, SignContext};
use crate::item::{Card, CustomField, FieldKind, ItemData, ItemKind, KeyData, UrlEntry};
use crate::totp::TotpConfig;
use crate::vault::Vault;
use crate::{Error, SecureRandom};
use crate::{crypto, format, xbox};

/// The format version of the package, the sealed package and the copy.
const VERSION: u8 = 1;

/// The package plaintext is zero-padded to 1 KiB (4.4).
const PACKAGE_PT_LEN: usize = 1024;

/// The copy plaintext is zero-padded up to the next 64 KiB (4.3).
const COPY_PAD: usize = 64 * 1024;

/// The copy ciphertext may not exceed 4 MiB (4.3); larger copies are
/// refused at build time.
pub const MAX_COPY: usize = 4 * 1024 * 1024;

/// The AAD label of the package box (5.1). `xbox` prefixes the purpose
/// label `vault/emergency-key/v1` to everything passed as AAD, so the box
/// authenticates both labels.
const PACKAGE_AAD_LABEL: &[u8] = b"vault/emergency-aad/v1";

/// The AAD label of the copy (4.3).
const COPY_AAD_LABEL: &[u8] = b"vault/emergency-copy/v1";

/// `CopyVault::kind` (4.3): the owner's own vault.
pub const KIND_OWNER: u8 = 1;
/// `CopyVault::kind` (4.3): a shared collection the owner belongs to.
pub const KIND_COLLECTION: u8 = 2;

/// The bound the server enforces on `wait` (4.5); the owner side refuses
/// the same range early.
pub const MIN_WAIT_SECS: u32 = 2_592_000;
/// The upper bound the server enforces on `wait` (4.5): ninety days.
pub const MAX_WAIT_SECS: u32 = 7_776_000;

/// The custom field marking a sealed item (item-reauth.md): a sealed item's
/// secret fields are empty and its envelope lives in this field.
pub const SEALED_FIELD: &str = "Vault sealed";

/// The package (4.2): one symmetric key and its context. This is the whole
/// plaintext of the box; the grantee needs nothing else to decrypt the
/// copy.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct EmergencyPackage {
    /// Always [`VERSION`].
    pub version: u8,
    /// The grant this package belongs to (4.1).
    pub grant_id: [u8; 16],
    /// The owner's identity fingerprint; binds the box and the signature.
    pub owner_fp: [u8; 32],
    /// The grantee's identity fingerprint; binds the box to them.
    pub grantee_fp: [u8; 32],
    /// Which rebuild of the grant this is (4.5); changes with every
    /// re-approval, revocation or wait change.
    pub package_epoch: u64,
    /// When the owner approved (4.5).
    pub issued: u64,
    /// How long the grantee must wait before the grant fires (4.1).
    pub wait_secs: u32,
    /// The one symmetric key every copy is encrypted under (5.1).
    pub copy_key: [u8; 32],
}

/// `copy_key` is left out: it opens every copy.
impl fmt::Debug for EmergencyPackage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EmergencyPackage")
            .field("version", &self.version)
            .field("package_epoch", &self.package_epoch)
            .field("wait_secs", &self.wait_secs)
            .finish_non_exhaustive()
    }
}

/// What the server stores and the grantee downloads (4.4): the box split
/// into its parts, plus the owner's hybrid signature over the `postcard` of
/// every field before `sig` (context [`SignContext::Emergency`]).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SealedPackage {
    /// Always [`VERSION`].
    pub version: u8,
    /// The grant this package belongs to (4.1).
    pub grant_id: [u8; 16],
    /// Which rebuild of the grant this is (4.5).
    pub package_epoch: u64,
    /// The owner's encoded [`PublicIdentity`]; the signature verifies
    /// against it.
    pub owner: Vec<u8>,
    /// X-Wing ciphertext from encapsulating the grantee's kem key.
    #[serde(with = "xwing_ct_ser")]
    pub xwing_ct: [u8; crate::xwing::CIPHERTEXT_LEN],
    /// The box nonce (5.2).
    pub nonce: [u8; crypto::NONCE_LEN],
    /// The box commitment: HMAC over the X-Wing shared secret (5.2).
    pub commit: [u8; 32],
    /// AEAD of the package padded to 1 KiB.
    pub ciphertext: Vec<u8>,
    /// The owner's hybrid signature over the `postcard` of every field
    /// before this one (4.4).
    pub sig: Vec<u8>,
}

/// The fields `SealedPackage::sig` covers, in order (4.4).
#[derive(Serialize, Deserialize)]
struct PackageHead {
    version: u8,
    grant_id: [u8; 16],
    package_epoch: u64,
    owner: Vec<u8>,
    #[serde(with = "xwing_ct_ser")]
    xwing_ct: [u8; crate::xwing::CIPHERTEXT_LEN],
    nonce: [u8; crypto::NONCE_LEN],
    commit: [u8; 32],
    ciphertext: Vec<u8>,
}

impl SealedPackage {
    fn head(&self) -> PackageHead {
        PackageHead {
            version: self.version,
            grant_id: self.grant_id,
            package_epoch: self.package_epoch,
            owner: self.owner.clone(),
            xwing_ct: self.xwing_ct,
            nonce: self.nonce,
            commit: self.commit,
            ciphertext: self.ciphertext.clone(),
        }
    }
}

/// The plaintext of the copy (4.3).
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct CopyPlain {
    /// Always [`VERSION`].
    pub version: u8,
    /// The grant this copy belongs to (4.1).
    pub grant_id: [u8; 16],
    /// Which copy of this epoch this is (4.5).
    pub copy_seq: u64,
    /// When the copy was made (4.5).
    pub made: u64,
    /// The owner's vault and/or chosen owned collections.
    pub vaults: Vec<CopyVault>,
}

impl fmt::Debug for CopyPlain {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CopyPlain")
            .field("version", &self.version)
            .field("grant_id", &self.grant_id)
            .field("copy_seq", &self.copy_seq)
            .field("made", &self.made)
            .field("vaults", &self.vaults)
            .finish()
    }
}

/// One vault of the copy (4.3).
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct CopyVault {
    /// Which vault this is (4.3).
    pub vault_id: [u8; 16],
    /// [`KIND_OWNER`] or [`KIND_COLLECTION`] (4.3).
    pub kind: u8,
    /// The vault's name at copy time.
    pub name: String,
    /// The vault's items, allow-listed.
    pub items: Vec<CopyItem>,
}

impl fmt::Debug for CopyVault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CopyVault")
            .field("vault_id", &self.vault_id)
            .field("kind", &self.kind)
            .field("name", &self.name)
            .field("items", &self.items)
            .finish()
    }
}

/// One item of the copy, built field by field (4.3), never by copying an
/// [`ItemData`]: a field added to `ItemData` later stays out of the copy
/// until it is added here too.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct CopyItem {
    /// Which item this is (4.3).
    pub item_id: [u8; 16],
    /// The item kind.
    #[zeroize(skip)]
    pub kind: ItemKind,
    /// The item title.
    pub title: String,
    /// The username.
    pub username: String,
    /// The password.
    pub password: String,
    /// The URL list.
    pub urls: Vec<UrlEntry>,
    /// The TOTP setup, if any.
    pub totp: Option<TotpConfig>,
    /// The card data, if any.
    pub card: Option<Card>,
    /// The identity data, if any.
    pub identity: Option<crate::item::Identity>,
    /// User fields only: every reserved `Vault …` field is dropped.
    pub fields: Vec<CustomField>,
    /// The notes.
    pub notes: String,
    /// When the item was created.
    pub created: u64,
    /// When the item was last modified.
    pub modified: u64,
    /// The private key, only when `include_keys`.
    pub key: Option<KeyData>,
    /// `true`: the item's secret fields are left empty (item-reauth.md).
    pub sealed: bool,
}

/// Everything in an item is private, so only what identifies the record is
/// printed: no title, user name, password, note or field.
impl fmt::Debug for CopyItem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CopyItem")
            .field("item_id", &self.item_id)
            .field("kind", &self.kind)
            .field("sealed", &self.sealed)
            .finish_non_exhaustive()
    }
}

/// The stored copy (4.3): AEAD under `copy_key` of the padded [`CopyPlain`],
/// plus the owner's hybrid signature over the `postcard` of every field
/// before `sig` (context [`SignContext::EmergencyCopy`]).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct EmergencyCopy {
    /// Always [`VERSION`].
    pub version: u8,
    /// The grant this copy belongs to (4.1).
    pub grant_id: [u8; 16],
    /// Which rebuild of the grant this is (4.5).
    pub package_epoch: u64,
    /// Which copy of this epoch this is (4.5).
    pub copy_seq: u64,
    /// When the copy was made (4.5).
    pub made: u64,
    /// The AEAD nonce (4.3).
    pub nonce: [u8; crypto::NONCE_LEN],
    /// The commitment: HMAC over the copy key (4.3).
    pub commit: [u8; 32],
    /// AEAD of the padded [`CopyPlain`].
    pub ciphertext: Vec<u8>,
    /// The owner's hybrid signature over the `postcard` of every field
    /// before this one (4.3).
    pub sig: Vec<u8>,
}

/// The fields `EmergencyCopy::sig` covers, in order (4.3).
#[derive(Serialize, Deserialize)]
struct CopyHead {
    version: u8,
    grant_id: [u8; 16],
    package_epoch: u64,
    copy_seq: u64,
    made: u64,
    nonce: [u8; crypto::NONCE_LEN],
    commit: [u8; 32],
    ciphertext: Vec<u8>,
}

impl EmergencyCopy {
    fn head(&self) -> CopyHead {
        CopyHead {
            version: self.version,
            grant_id: self.grant_id,
            package_epoch: self.package_epoch,
            copy_seq: self.copy_seq,
            made: self.made,
            nonce: self.nonce,
            commit: self.commit,
            ciphertext: self.ciphertext.clone(),
        }
    }
}

/// A custom field the vault keeps for itself. Every reserved name lives in
/// the `Vault ` namespace (item.rs, health.rs, item-reauth.md), so the copy
/// drops that whole namespace and keeps only fields the user typed.
fn is_vault_field(f: &CustomField) -> bool {
    f.name.starts_with("Vault ")
}

fn package_aad(grant_id: &[u8; 16], package_epoch: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(PACKAGE_AAD_LABEL.len() + 16 + 8);
    aad.extend_from_slice(PACKAGE_AAD_LABEL);
    aad.extend_from_slice(grant_id);
    aad.extend_from_slice(&package_epoch.to_le_bytes());
    aad
}

fn copy_aad(grant_id: &[u8; 16], package_epoch: u64, copy_seq: u64, made: u64) -> Vec<u8> {
    let mut aad = Vec::with_capacity(COPY_AAD_LABEL.len() + 16 + 8 + 8 + 8);
    aad.extend_from_slice(COPY_AAD_LABEL);
    aad.extend_from_slice(grant_id);
    aad.extend_from_slice(&package_epoch.to_le_bytes());
    aad.extend_from_slice(&copy_seq.to_le_bytes());
    aad.extend_from_slice(&made.to_le_bytes());
    aad
}

/// `serde` implements arrays only up to 32, and the X-Wing ciphertext is
/// 1120 bytes: serialize it as a fixed tuple, exactly as `format::arr48`
/// does for the wrapped item key. No length goes on the wire.
mod xwing_ct_ser {
    use core::fmt;
    use serde::de::{self, SeqAccess, Visitor};
    use serde::ser::SerializeTuple;
    use serde::{Deserializer, Serializer};

    const N: usize = crate::xwing::CIPHERTEXT_LEN;

    pub fn serialize<S: Serializer>(v: &[u8; N], s: S) -> Result<S::Ok, S::Error> {
        let mut t = s.serialize_tuple(N)?;
        for b in v {
            t.serialize_element(b)?;
        }
        t.end()
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<[u8; N], D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = [u8; N];
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("1120 bytes")
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut a: A) -> Result<[u8; N], A::Error> {
                let mut out = [0u8; N];
                for (i, o) in out.iter_mut().enumerate() {
                    *o = a
                        .next_element()?
                        .ok_or_else(|| de::Error::invalid_length(i, &self))?;
                }
                Ok(out)
            }
        }
        d.deserialize_tuple(N, V)
    }
}

impl EmergencyPackage {
    /// Seal the package to the grantee (5.1): X-Wing to the grantee's kem
    /// key with the release secret `R` mixed into the key, so the box opens
    /// only with both the X-Wing secret and `R`. `copy_key` and `R` are made
    /// by the caller (5.2 step 2): `R` is uploaded with the grant, `copy_key`
    /// decrypts every copy.
    ///
    /// The box binds the grantee (recipient), the owner fingerprint and the
    /// package epoch (5.1 and the box-binding note); the AAD binds the grant
    /// id and the epoch. `issued` stays out of the AAD: the grantee cannot
    /// know it before opening (it is inside the plaintext), and the epoch
    /// already names the rebuild exactly.
    pub fn seal(
        &self,
        rng: &mut dyn SecureRandom,
        owner: &Identity,
        grantee: &PublicIdentity,
        r: &[u8; 32],
    ) -> Result<SealedPackage, Error> {
        if self.version != VERSION {
            return Err(Error::Unsupported);
        }
        if !(MIN_WAIT_SECS..=MAX_WAIT_SECS).contains(&self.wait_secs) {
            return Err(Error::BadSetting);
        }
        let owner_fp = owner.public().fingerprint();
        if self.owner_fp != owner_fp || self.grantee_fp != grantee.fingerprint() {
            return Err(Error::Malformed);
        }
        let epoch = self.package_epoch.to_le_bytes();
        let ids: [&[u8]; 2] = [&self.owner_fp, &epoch];
        let bind = xbox::Bind {
            recipient_fp: self.grantee_fp,
            ids: &ids,
        };
        // The package plaintext is the postcard padded to 1 KiB (4.4).
        let encoded = format::encode_secret(self);
        if encoded.len() > PACKAGE_PT_LEN {
            return Err(Error::Malformed);
        }
        let mut pt = Zeroizing::new(vec![0u8; PACKAGE_PT_LEN]);
        pt[..encoded.len()].copy_from_slice(&encoded);
        let boxed = xbox::seal(
            rng,
            &grantee.kem,
            xbox::Purpose::EmergencyKey,
            &bind,
            &package_aad(&self.grant_id, self.package_epoch),
            &pt,
            Some(r),
        )?;
        let mut sealed = split_box(boxed)?;
        sealed.grant_id = self.grant_id;
        sealed.package_epoch = self.package_epoch;
        sealed.owner = owner.public().to_bytes();
        if format::encode(&sealed).len() > 8 * 1024 {
            // The server accepts packages up to 8 KiB (4.5).
            return Err(Error::Malformed);
        }
        sealed.sig = owner.sign_for(SignContext::Emergency, &format::encode(&sealed.head()))?;
        Ok(sealed)
    }
}

impl SealedPackage {
    /// Open the package with the grantee's identity and the release secret
    /// `R` (5.3 step 3). `expected_owner` is the fingerprint the grantee
    /// stored when they accepted the grant: the owner recorded in the package
    /// is only the sender's claim, and whoever holds `R` could otherwise make
    /// a package of their own.
    pub fn open(
        &self,
        grantee: &Identity,
        r: &[u8; 32],
        expected_owner: &[u8; 32],
    ) -> Result<EmergencyPackage, Error> {
        if self.version != VERSION {
            return Err(Error::Unsupported);
        }
        let owner = PublicIdentity::from_bytes(&self.owner)?;
        if owner.fingerprint() != *expected_owner {
            return Err(Error::BadSignature);
        }
        if !owner.verify_for(
            SignContext::Emergency,
            &format::encode(&self.head()),
            &self.sig,
        ) {
            return Err(Error::BadSignature);
        }
        let owner_fp = owner.fingerprint();
        let epoch = self.package_epoch.to_le_bytes();
        let ids: [&[u8]; 2] = [&owner_fp, &epoch];
        let bind = xbox::Bind {
            recipient_fp: grantee.public().fingerprint(),
            ids: &ids,
        };
        let pt = grantee.open_box(
            xbox::Purpose::EmergencyKey,
            &bind,
            &package_aad(&self.grant_id, self.package_epoch),
            &join_box(self),
            Some(r),
        )?;
        if pt.len() != PACKAGE_PT_LEN {
            return Err(Error::Malformed);
        }
        let (pkg, rest) =
            postcard::take_from_bytes::<EmergencyPackage>(&pt).map_err(|_| Error::Malformed)?;
        // The padding after the package must be zeros (4.4).
        if !rest.iter().all(|&b| b == 0) {
            return Err(Error::Malformed);
        }
        if pkg.version != VERSION
            || pkg.grant_id != self.grant_id
            || pkg.package_epoch != self.package_epoch
            || pkg.owner_fp != owner_fp
            || pkg.grantee_fp != grantee.public().fingerprint()
        {
            return Err(Error::Malformed);
        }
        Ok(pkg)
    }
}

/// Split a box from [`xbox::seal`] into the stored parts (4.4). The box
/// layout is fixed there: version, xwing ciphertext, nonce, commitment,
/// `u32 LE` ciphertext length, ciphertext.
fn split_box(boxed: Vec<u8>) -> Result<SealedPackage, Error> {
    let head = 1 + crate::xwing::CIPHERTEXT_LEN + crypto::NONCE_LEN + 32 + 4;
    if boxed.len() < head + crypto::TAG_LEN {
        return Err(Error::Malformed);
    }
    let (&version, rest) = boxed.split_first().expect("checked above");
    let (xwing_ct, rest) = rest.split_at(crate::xwing::CIPHERTEXT_LEN);
    let (nonce, rest) = rest.split_at(crypto::NONCE_LEN);
    let (commit, rest) = rest.split_at(32);
    let (len, ciphertext) = rest.split_at(4);
    let len = u32::from_le_bytes(len.try_into().expect("4 bytes")) as usize;
    if len != ciphertext.len() {
        return Err(Error::Malformed);
    }
    Ok(SealedPackage {
        version,
        grant_id: [0; 16],
        package_epoch: 0,
        owner: Vec::new(),
        xwing_ct: xwing_ct.try_into().expect("checked above"),
        nonce: nonce.try_into().expect("checked above"),
        commit: commit.try_into().expect("checked above"),
        ciphertext: ciphertext.to_vec(),
        sig: Vec::new(),
    })
}

/// Rebuild the box bytes [`xbox::seal`] wrote, from the stored parts.
fn join_box(sealed: &SealedPackage) -> Vec<u8> {
    let mut out = Vec::with_capacity(sealed.ciphertext.len() + 1 + 1120 + 24 + 32 + 4);
    out.push(1); // the xbox version byte
    out.extend_from_slice(&sealed.xwing_ct);
    out.extend_from_slice(&sealed.nonce);
    out.extend_from_slice(&sealed.commit);
    out.extend_from_slice(&(sealed.ciphertext.len() as u32).to_le_bytes());
    out.extend_from_slice(&sealed.ciphertext);
    out
}

impl CopyPlain {
    /// A copy plaintext for one epoch (4.3).
    pub fn new(grant_id: [u8; 16], copy_seq: u64, made: u64, vaults: Vec<CopyVault>) -> CopyPlain {
        CopyPlain {
            version: VERSION,
            grant_id,
            copy_seq,
            made,
            vaults,
        }
    }

    /// Seal the copy (4.3): the plaintext is the `postcard`, then a `u32 LE`
    /// length and zero padding up to the next 64 KiB; the ciphertext is AEAD
    /// under `copy_key` with the commitment rule, and the owner signs the
    /// stored form. Copies over 4 MiB are refused.
    pub fn seal(
        &self,
        rng: &mut dyn SecureRandom,
        owner: &Identity,
        copy_key: &[u8; 32],
        package_epoch: u64,
    ) -> Result<EmergencyCopy, Error> {
        if self.version != VERSION {
            return Err(Error::Unsupported);
        }
        let encoded = format::encode_secret(self);
        let len = encoded.len();
        let padded = (len + 4).div_ceil(COPY_PAD) * COPY_PAD;
        if padded + crypto::TAG_LEN > MAX_COPY {
            return Err(Error::Malformed);
        }
        let mut pt = Zeroizing::new(vec![0u8; padded]);
        pt[..len].copy_from_slice(&encoded);
        pt[len..len + 4].copy_from_slice(&(len as u32).to_le_bytes());
        let sealed = crypto::seal(
            rng,
            &crate::secret::Key::from_bytes(*copy_key),
            &copy_aad(&self.grant_id, package_epoch, self.copy_seq, self.made),
            &pt,
        )?;
        let copy = EmergencyCopy {
            version: VERSION,
            grant_id: self.grant_id,
            package_epoch,
            copy_seq: self.copy_seq,
            made: self.made,
            nonce: sealed.nonce,
            commit: sealed.commit,
            ciphertext: sealed.ciphertext,
            sig: Vec::new(),
        };
        let sig = owner.sign_for(SignContext::EmergencyCopy, &format::encode(&copy.head()))?;
        Ok(EmergencyCopy { sig, ..copy })
    }
}

impl EmergencyCopy {
    /// Open the copy (5.3 step 4): the owner's signature, then the commitment
    /// and decryption under `copy_key`, then the padded plaintext back to the
    /// copy.
    pub fn open(&self, owner: &PublicIdentity, copy_key: &[u8; 32]) -> Result<CopyPlain, Error> {
        if self.version != VERSION {
            return Err(Error::Unsupported);
        }
        if !owner.verify_for(
            SignContext::EmergencyCopy,
            &format::encode(&self.head()),
            &self.sig,
        ) {
            return Err(Error::BadSignature);
        }
        let pt = crypto::open(
            &crate::secret::Key::from_bytes(*copy_key),
            &self.nonce,
            &self.commit,
            &self.ciphertext,
            &copy_aad(&self.grant_id, self.package_epoch, self.copy_seq, self.made),
        )
        .map_err(|e| match e {
            crypto::OpenError::WrongKey => Error::WrongFactor,
            crypto::OpenError::Corrupt => Error::CorruptBody,
        })?;
        if pt.len() % COPY_PAD != 0 {
            return Err(Error::Malformed);
        }
        // Unpad: the postcard, then the `u32 LE` length, then zeros (4.3).
        let (plain, rest) =
            postcard::take_from_bytes::<CopyPlain>(&pt).map_err(|_| Error::Malformed)?;
        let Some((len, pad)) = rest.split_first_chunk::<4>() else {
            return Err(Error::Malformed);
        };
        let body_len = u32::from_le_bytes(*len) as usize;
        if body_len != pt.len() - pad.len() - 4 || !pad.iter().all(|&b| b == 0) {
            return Err(Error::Malformed);
        }
        if plain.version != VERSION
            || plain.grant_id != self.grant_id
            || plain.copy_seq != self.copy_seq
            || plain.made != self.made
        {
            return Err(Error::Malformed);
        }
        Ok(plain)
    }
}

impl CopyItem {
    /// One stored item as the copy holds it. Trashed items and password
    /// history are left out; reserved `Vault …` fields are dropped; the
    /// private key only with `include_keys`.
    pub fn from_data(item_id: [u8; 16], data: &ItemData, include_keys: bool) -> CopyItem {
        let mut item = CopyItem {
            item_id,
            kind: data.kind,
            title: data.title.clone(),
            username: data.username.clone(),
            password: data.password.clone(),
            urls: data.urls.clone(),
            totp: data.totp.clone(),
            card: data.card.clone(),
            identity: data.identity.clone(),
            fields: data
                .fields
                .iter()
                .filter(|f| !is_vault_field(f))
                .cloned()
                .collect(),
            notes: data.notes.clone(),
            created: data.created,
            modified: data.modified,
            key: if include_keys { data.key.clone() } else { None },
            sealed: data.fields.iter().any(|f| f.name == SEALED_FIELD),
        };
        // Sealing empties these; should one be filled again by an older
        // program, it still stays out.
        if item.sealed {
            item.password.zeroize();
            item.notes.zeroize();
            item.totp = None;
            item.card = None;
            item.identity = None;
            item.key = None;
            item.fields.retain(|f| f.kind != FieldKind::Hidden);
        }
        item
    }
}

impl CopyVault {
    /// Every live item of an open vault, as the copy holds it: system records
    /// and trashed items are skipped.
    pub fn from_vault(
        vault: &Vault,
        kind: u8,
        name: &str,
        include_keys: bool,
    ) -> Result<CopyVault, Error> {
        if kind != KIND_OWNER && kind != KIND_COLLECTION {
            return Err(Error::Malformed);
        }
        let mut items = Vec::new();
        for id in vault.item_ids() {
            let bytes = vault.get_item(id)?;
            if crate::item::is_system_record(&bytes) {
                continue;
            }
            let data = ItemData::from_bytes(&bytes)?;
            if data.trashed_at().is_some() {
                continue;
            }
            items.push(CopyItem::from_data(*id, &data, include_keys));
        }
        Ok(CopyVault {
            vault_id: vault.vault_id(),
            kind,
            name: name.to_owned(),
            items,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::item::{FieldKind, Identity as ItemIdentity};
    use crate::origin::MatchMode;
    use crate::tests::TestRng;
    use crate::totp::TotpAlgorithm;
    use sha2::{Digest, Sha256};

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    fn owner() -> Identity {
        Identity::from_seed([0x11; 32])
    }

    fn grantee() -> Identity {
        Identity::from_seed([0x22; 32])
    }

    fn vector_package() -> EmergencyPackage {
        EmergencyPackage {
            version: VERSION,
            grant_id: [0xAA; 16],
            owner_fp: owner().public().fingerprint(),
            grantee_fp: grantee().public().fingerprint(),
            package_epoch: 7,
            issued: 1_700_000_000,
            wait_secs: MIN_WAIT_SECS,
            copy_key: [0x44; 32],
        }
    }

    fn vector_copy() -> CopyPlain {
        CopyPlain::new(
            [0xAA; 16],
            1,
            1_700_000_000,
            vec![CopyVault {
                vault_id: [0x33; 16],
                kind: KIND_OWNER,
                name: "Vector vault".into(),
                items: vec![
                    CopyItem {
                        item_id: [0x01; 16],
                        kind: ItemKind::Login,
                        title: "Vector one".into(),
                        username: "vector-one@example.com".into(),
                        password: "pw-one".into(),
                        urls: vec![],
                        totp: None,
                        card: None,
                        identity: None,
                        fields: vec![],
                        notes: String::new(),
                        created: 1,
                        modified: 2,
                        key: None,
                        sealed: false,
                    },
                    CopyItem {
                        item_id: [0x02; 16],
                        kind: ItemKind::Note,
                        title: "Vector two".into(),
                        username: String::new(),
                        password: String::new(),
                        urls: vec![],
                        totp: None,
                        card: None,
                        identity: None,
                        fields: vec![],
                        notes: "vector notes".into(),
                        created: 3,
                        modified: 4,
                        key: None,
                        sealed: false,
                    },
                ],
            }],
        )
    }

    #[test]
    fn vectors() {
        let owner = owner();
        let grantee = grantee();
        let mut rng = TestRng(9);
        // 5.2 step 2: make copy_key and R first, then seal.
        let mut copy_key = [0u8; 32];
        rng.fill(&mut copy_key).unwrap();
        let mut r = [0u8; 32];
        rng.fill(&mut r).unwrap();

        let pkg = vector_package();
        let sealed = pkg.seal(&mut rng, &owner, &grantee.public(), &r).unwrap();

        // The X-Wing secret and the box key, recomputed the way `xbox`
        // derives them (5.1): ss from the ciphertext, K over ss||R with the
        // salt SHA-256(ct) and the purpose label plus the binding.
        let ss = *grantee.kem().decapsulate(&sealed.xwing_ct).unwrap();
        let mut ikm = [0u8; 64];
        ikm[..32].copy_from_slice(&ss);
        ikm[32..].copy_from_slice(&r);
        let salt: [u8; 32] = Sha256::digest(sealed.xwing_ct).into();
        let mut bind = Vec::new();
        bind.extend_from_slice(&pkg.grantee_fp);
        bind.extend_from_slice(&2u16.to_le_bytes());
        bind.extend_from_slice(&32u16.to_le_bytes());
        bind.extend_from_slice(&pkg.owner_fp);
        bind.extend_from_slice(&8u16.to_le_bytes());
        bind.extend_from_slice(&7u64.to_le_bytes());
        let k = crypto::hkdf(
            &ikm,
            Some(&salt),
            &[xbox::Purpose::EmergencyKey.label(), bind.as_slice()],
        );

        assert_eq!(hex(&r), PIN_R);
        assert_eq!(hex(&copy_key), PIN_COPY_KEY);
        assert_eq!(hex(&ss), PIN_SS);
        assert_eq!(hex(k.as_bytes()), PIN_K);
        assert_eq!(hex(&format::encode(&sealed)), PIN_SEALED);

        let plain = vector_copy();
        let copy = plain.seal(&mut rng, &owner, &copy_key, 7).unwrap();
        // The copy's context fields match the package (4.3).
        assert_eq!(copy.version, VERSION);
        assert_eq!(copy.grant_id, [0xAA; 16]);
        assert_eq!(copy.package_epoch, 7);
        assert_eq!(copy.copy_seq, 1);
        assert_eq!(copy.made, 1_700_000_000);
        assert_eq!(hex(&format::encode(&plain)), PIN_COPY_PLAIN);
        assert_eq!(hex(&copy.sig), PIN_COPY_SIG);
        let (nonce, commit) = PIN_COPY_NONCE_COMMIT.split_once('|').unwrap();
        assert_eq!(hex(&copy.nonce), nonce);
        assert_eq!(hex(&copy.commit), commit);
    }

    #[test]
    fn package_round_trip() {
        let owner = owner();
        let grantee = grantee();
        let mut rng = TestRng(3);
        let pkg = vector_package();
        let sealed = pkg
            .seal(&mut rng, &owner, &grantee.public(), &[0x55; 32])
            .unwrap();
        let opened = sealed
            .open(&grantee, &[0x55; 32], &owner.public().fingerprint())
            .unwrap();
        assert_eq!(opened, pkg);
    }

    #[test]
    fn box_needs_both_ss_and_r() {
        let owner = owner();
        let grantee = grantee();
        let stranger = Identity::from_seed([0x66; 32]);
        let mut rng = TestRng(4);
        let pkg = vector_package();
        let r = [0x77; 32];
        let sealed = pkg.seal(&mut rng, &owner, &grantee.public(), &r).unwrap();

        // The right grantee without the right R fails at the commitment.
        assert_eq!(
            sealed
                .open(&grantee, &[0x88; 32], &owner.public().fingerprint())
                .unwrap_err(),
            Error::WrongFactor
        );
        // The right R without the right grantee fails too (a box bound to
        // someone else is not for this identity).
        assert_eq!(
            sealed
                .open(&stranger, &r, &owner.public().fingerprint())
                .unwrap_err(),
            Error::WrongFactor
        );
        // A rebuilt package (new epoch) changes the binding: the old box
        // no longer opens. The signature covers the changed field, so re-sign
        // to reach the box itself.
        let mut rebuilt = sealed.clone();
        rebuilt.package_epoch = 8;
        rebuilt.sig = owner
            .sign_for(SignContext::Emergency, &format::encode(&rebuilt.head()))
            .unwrap();
        assert_eq!(
            rebuilt
                .open(&grantee, &r, &owner.public().fingerprint())
                .unwrap_err(),
            Error::WrongFactor
        );
        // Altered AAD material (the grant id) fails past the commitment.
        let mut tampered = sealed.clone();
        tampered.grant_id[0] ^= 1;
        tampered.sig = owner
            .sign_for(SignContext::Emergency, &format::encode(&tampered.head()))
            .unwrap();
        assert_eq!(
            tampered
                .open(&grantee, &r, &owner.public().fingerprint())
                .unwrap_err(),
            Error::CorruptItem
        );
        // Without a re-signature, any altered field is caught by the signature
        // first.
        let mut tampered = sealed.clone();
        tampered.ciphertext[0] ^= 1;
        assert_eq!(
            tampered
                .open(&grantee, &r, &owner.public().fingerprint())
                .unwrap_err(),
            Error::BadSignature
        );
    }

    #[test]
    fn copy_round_trip_and_guards() {
        let owner = owner();
        let mut rng = TestRng(5);
        let copy_key = [0x99; 32];
        let plain = vector_copy();
        let copy = plain.seal(&mut rng, &owner, &copy_key, 7).unwrap();
        assert_eq!(copy.open(&owner.public(), &copy_key).unwrap(), plain);

        // Wrong copy_key fails at the commitment.
        assert_eq!(
            copy.open(&owner.public(), &[0x12; 32]).unwrap_err(),
            Error::WrongFactor
        );
        // Altered ciphertext fails past the commitment (re-signed, so the
        // signature does not catch it first).
        let mut tampered = copy.clone();
        tampered.ciphertext[0] ^= 1;
        tampered.sig = owner
            .sign_for(
                SignContext::EmergencyCopy,
                &format::encode(&tampered.head()),
            )
            .unwrap();
        assert_eq!(
            tampered.open(&owner.public(), &copy_key).unwrap_err(),
            Error::CorruptBody
        );
        // A changed context field without a re-signature is caught by the
        // signature first.
        let mut tampered = copy.clone();
        tampered.copy_seq = 2;
        assert_eq!(
            tampered.open(&owner.public(), &copy_key).unwrap_err(),
            Error::BadSignature
        );
        // A copy over 4 MiB is refused at build time (4.3).
        let mut big = vector_copy();
        big.vaults[0].items[0].notes = "x".repeat(MAX_COPY);
        assert_eq!(
            big.seal(&mut rng, &owner, &copy_key, 7).unwrap_err(),
            Error::Malformed
        );
        // Versions outside 1 are not supported.
        let mut old = copy.clone();
        old.version = 2;
        assert_eq!(
            old.open(&owner.public(), &copy_key).unwrap_err(),
            Error::Unsupported
        );
    }

    #[test]
    fn signatures() {
        let owner = owner();
        let grantee = grantee();
        let other = Identity::from_seed([0x66; 32]);
        let mut rng = TestRng(6);
        let pkg = vector_package();
        let sealed = pkg
            .seal(&mut rng, &owner, &grantee.public(), &[0x77; 32])
            .unwrap();
        let copy = vector_copy()
            .seal(&mut rng, &owner, &[0x99; 32], 7)
            .unwrap();

        // Each half of the hybrid signature: ML-DSA-65 then Ed25519.
        let head = format::encode(&sealed.head());
        let mut tampered = sealed.sig.clone();
        tampered[0] ^= 1; // ML-DSA half
        assert!(
            !owner
                .public()
                .verify_for(SignContext::Emergency, &head, &tampered)
        );
        let mut tampered = sealed.sig.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 1; // Ed25519 half
        assert!(
            !owner
                .public()
                .verify_for(SignContext::Emergency, &head, &tampered)
        );

        // Wrong context.
        assert!(
            !owner
                .public()
                .verify_for(SignContext::EmergencyCopy, &head, &sealed.sig)
        );
        let copy_head = format::encode(&copy.head());
        assert!(
            !owner
                .public()
                .verify_for(SignContext::Emergency, &copy_head, &copy.sig)
        );

        // Swapped owner identity.
        assert!(
            !other
                .public()
                .verify_for(SignContext::Emergency, &head, &sealed.sig)
        );
        assert!(
            !other
                .public()
                .verify_for(SignContext::EmergencyCopy, &copy_head, &copy.sig)
        );

        // Both verify with the right owner.
        assert!(
            owner
                .public()
                .verify_for(SignContext::Emergency, &head, &sealed.sig)
        );
        assert!(
            owner
                .public()
                .verify_for(SignContext::EmergencyCopy, &copy_head, &copy.sig)
        );
    }

    fn field(name: &str, value: &str) -> CustomField {
        CustomField {
            name: name.into(),
            value: value.into(),
            kind: FieldKind::Text,
        }
    }

    #[test]
    fn copy_contents() {
        let owner = owner();
        let mut rng = TestRng(11);
        let mut vault = Vault::new(&mut rng).unwrap();

        // Every setting kind, each holding a secret the copy must not carry.
        let settings: [(&str, Vec<u8>); 8] = [
            (
                "cloud-sync",
                b"MKR cloud-sync admin key and API token".to_vec(),
            ),
            ("sharing-identity", owner.public().to_bytes()),
            ("recovery-split/share", b"MKR recovery-split share".to_vec()),
            (
                "emergency/0123456789abcdef0123456789abcdef",
                b"MKR emergency grant record".to_vec(),
            ),
            ("device/0000000000000001", b"MKR device record".to_vec()),
            ("travel-collection", b"MKR travel collection list".to_vec()),
            (
                "travel-collections",
                b"MKR travel collections index".to_vec(),
            ),
            ("sends", b"MKR sends index".to_vec()),
        ];
        for (name, value) in &settings {
            vault.set_setting(name, Some(value)).unwrap();
        }

        // A login with every reserved field and a user field.
        let id_a = vault.new_item_id(&mut rng).unwrap();
        let mut a = ItemData::new(ItemKind::Login, "MKR-A-title");
        a.username = "MKR-A-username".into();
        a.password = "MKR-A-password".into();
        a.urls = vec![UrlEntry {
            url: "https://MKR-A-url.example".into(),
            mode: MatchMode::Origin,
            allow_http: false,
        }];
        a.totp = Some(TotpConfig {
            secret: b"MKR-A-totp-secret".to_vec(),
            digits: 6,
            period: 30,
            algorithm: TotpAlgorithm::Sha1,
        });
        a.identity = Some(ItemIdentity {
            given_name: "MKR-A-name".into(),
            ..Default::default()
        });
        a.fields = vec![
            field("MKR-A-user-field", "MKR-A-user-value"),
            field("Vault old password 1", "MKR-A-oldpw-1"),
            field("Vault old password 2", "MKR-A-oldpw-2"),
            field("Vault health dismissed breached", "MKR-A-dismiss-breached"),
            field("Vault health dismissed reused", "MKR-A-dismiss-reused"),
            field("Vault health dismissed weak", "MKR-A-dismiss-weak"),
            field("Vault health dismissed old", "MKR-A-dismiss-old"),
            field("Vault health dismissed two-step", "MKR-A-dismiss-two-step"),
            field("Vault reauth", "MKR-A-reauth"),
        ];
        a.notes = "MKR-A-notes".into();
        a.created = 1_699_000_000;
        a.modified = 1_700_000_000;
        vault.put_item(&mut rng, &id_a, &a.to_bytes()).unwrap();

        // A sealed item: envelope fields, empty secrets, one user field.
        let id_b = vault.new_item_id(&mut rng).unwrap();
        let mut b = ItemData::new(ItemKind::Note, "MKR-B-title");
        b.fields = vec![
            field(SEALED_FIELD, "MKR-B-sealed-envelope"),
            field("Vault sealed after", "MKR-B-sealed-after"),
            field("MKR-B-user-field", "MKR-B-user-value"),
        ];
        vault.put_item(&mut rng, &id_b, &b.to_bytes()).unwrap();

        // An item with a private key.
        let id_c = vault.new_item_id(&mut rng).unwrap();
        let mut c = ItemData::new(ItemKind::Login, "MKR-C-title");
        c.password = "MKR-C-password".into();
        c.key = Some(KeyData::Ssh {
            openssh: "-----BEGIN OPENSSH PRIVATE KEY-----\nMKR-C-ssh-key\n-----END OPENSSH PRIVATE KEY-----\n".into(),
            confirm: false,
        });
        vault.put_item(&mut rng, &id_c, &c.to_bytes()).unwrap();

        // A trashed item.
        let id_d = vault.new_item_id(&mut rng).unwrap();
        let mut d = ItemData::new(ItemKind::Login, "MKR-D-title");
        d.password = "MKR-D-trashed-password".into();
        d.set_trashed(Some(1_700_000_000));
        vault.put_item(&mut rng, &id_d, &d.to_bytes()).unwrap();

        // A system record: skipped by the builder.
        let id_sys = vault.new_item_id(&mut rng).unwrap();
        vault
            .put_item(
                &mut rng,
                &id_sys,
                &[crate::item::SYSTEM_RECORD_SCHEMA, 0xDE, 0xAD],
            )
            .unwrap();

        let plain = CopyPlain::new(
            [0xAA; 16],
            1,
            1_700_000_000,
            vec![CopyVault::from_vault(&vault, KIND_OWNER, "Owner vault", true).unwrap()],
        );
        let bytes = format::encode(&plain);
        let has = |needle: &[u8]| bytes.windows(needle.len()).any(|w| w == needle);

        // The allow-listed parts are there.
        for marker in [
            "MKR-A-title",
            "MKR-A-username",
            "MKR-A-password",
            "MKR-A-url",
            "MKR-A-totp-secret",
            "MKR-A-name",
            "MKR-A-user-field",
            "MKR-A-user-value",
            "MKR-A-notes",
            "MKR-B-title",
            "MKR-B-user-field",
            "MKR-B-user-value",
            "MKR-C-title",
            "MKR-C-password",
            "MKR-C-ssh-key",
        ] {
            assert!(has(marker.as_bytes()), "missing from the copy: {marker}");
        }

        // No setting, no reserved field, no trashed item, no envelope.
        for (_, value) in &settings {
            assert!(!has(value), "a setting leaked into the copy");
        }
        for marker in [
            "MKR-A-oldpw-1",
            "MKR-A-oldpw-2",
            "MKR-A-dismiss-breached",
            "MKR-A-dismiss-reused",
            "MKR-A-dismiss-weak",
            "MKR-A-dismiss-old",
            "MKR-A-dismiss-two-step",
            "MKR-A-reauth",
            "MKR-B-sealed-envelope",
            "MKR-B-sealed-after",
            "MKR-D-title",
            "MKR-D-trashed-password",
        ] {
            assert!(!has(marker.as_bytes()), "leaked into the copy: {marker}");
        }
        // No reserved field name survives, and no vault keeps anything else
        // either: the copy holds no `Vault ` string at all.
        assert!(!has(b"Vault "));
        // The trashed item and the system record are gone; A, B, C remain.
        assert_eq!(plain.vaults[0].items.len(), 3);
        assert_eq!(plain.vaults[0].vault_id, vault.vault_id());
        assert_eq!(plain.vaults[0].kind, KIND_OWNER);
        // The sealed item is flagged, the others are not.
        let by_id: Vec<&CopyItem> = plain.vaults[0].items.iter().collect();
        assert!(by_id.iter().any(|i| i.item_id == id_b && i.sealed));
        assert!(by_id.iter().all(|i| i.item_id == id_b || !i.sealed));

        // Without keys, the private key is the only thing that drops out.
        let no_keys = CopyVault::from_vault(&vault, KIND_OWNER, "Owner vault", false).unwrap();
        let bytes_no_keys =
            format::encode(&CopyPlain::new([0xAA; 16], 1, 1_700_000_000, vec![no_keys]));
        let has2 = |needle: &[u8]| bytes_no_keys.windows(needle.len()).any(|w| w == needle);
        assert!(!has2(b"MKR-C-ssh-key"));
        assert!(has2(b"MKR-C-password"));
        assert!(has2(b"MKR-C-title"));

        // The builder is an allow-list over ItemData: a fully populated item
        // comes out exactly as the fields named in CopyItem, nothing else.
        let mut full = ItemData::new(ItemKind::Login, "MKR-F-title");
        full.username = "MKR-F-username".into();
        full.password = "MKR-F-password".into();
        full.urls = vec![UrlEntry {
            url: "https://MKR-F-url.example".into(),
            mode: MatchMode::Origin,
            allow_http: true,
        }];
        full.totp = Some(TotpConfig {
            secret: b"MKR-F-totp".to_vec(),
            digits: 8,
            period: 60,
            algorithm: TotpAlgorithm::Sha256,
        });
        full.card = Some(Card {
            holder: "MKR-F-card-holder".into(),
            ..Default::default()
        });
        full.identity = Some(ItemIdentity {
            family_name: "MKR-F-identity".into(),
            ..Default::default()
        });
        full.fields = vec![
            field("MKR-F-user-field", "MKR-F-user-value"),
            field("Vault old password 1", "MKR-F-oldpw"),
        ];
        full.notes = "MKR-F-notes".into();
        full.created = 11;
        full.modified = 22;
        full.key = Some(KeyData::OpenPgp {
            tsk: b"MKR-F-openpgp".to_vec(),
            confirm: true,
        });
        let item = CopyItem::from_data([0x0F; 16], &full, true);
        assert_eq!(
            item,
            CopyItem {
                item_id: [0x0F; 16],
                kind: ItemKind::Login,
                title: "MKR-F-title".into(),
                username: "MKR-F-username".into(),
                password: "MKR-F-password".into(),
                urls: full.urls.clone(),
                totp: full.totp.clone(),
                card: full.card.clone(),
                identity: full.identity.clone(),
                fields: vec![field("MKR-F-user-field", "MKR-F-user-value")],
                notes: "MKR-F-notes".into(),
                created: 11,
                modified: 22,
                key: full.key.clone(),
                sealed: false,
            }
        );
    }

    // Pinned vectors (10): fixed RNG, fixed seeds. Filled in from the first
    // run of this test; regenerate with `cargo test -p vault-core vectors`.
    const PIN_R: &str = "d3f727c49d1d87a046d094673fe158e66fe4552e6303e6e2d9c9b44b95d1d168";
    const PIN_COPY_KEY: &str = "6931361ccc09796a8a74d62d958346d8b42a27203b97d38622f196a95e48644f";
    const PIN_SS: &str = "6bac6406295b5eca32935f205d3e03044055d1a413beba2f0286ec3bd21f005a";
    const PIN_K: &str = "e7c40eec94a2f1cabd4f78341aaaf8b1359cea0941665c32c640ada410bfd939";
    const PIN_SEALED: &str = "01aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa078419c0093ee82f91943b74d1544cd6afd9c06717d61e61d9cc5b2cb110d276358a12a3d78ed5a90bb01bcceee2075e6ab00296ad45524ab9124e6c589d1e9735e8e484261548b59a534ca86f7e723641730ed4e9a05646b161160aa145b373440de358a3ff131130c17b2078b45636c0496605c36508fb0906f071a09e906aee086e538cc5d7459008c4cb9ba156c80ab5a49a3d35cc2809e5b424d2109c84084719aefde2c0316aa59c2212ebf4cd1987bb08d58a4e4285a5cb60d9a36ba53560f2ac38aa622fe19c55cdd4631c629f62631d9844c45766595caa7d349920a8254697457df1089f9fbac47ed6a2754789c8785253cb32483cae8b13ab3cb5aec8f52c646c46521340da0390de7621722187ef8065ba019282396cf3e69740e306efbbcc21b799fc880694f08b778b9b7b8c49e973214e07bdc010a8c3400f9e644497fb413157336e6b26132108eb2332761135c3c79ffa6598d4fa8c67528908a1a51b113d3a1873a94083f0818a13f86e29361304fa5995ac31c69389ea111e316aa64e849c0574b2a308a335227a98fa96196b4188a455fd2b03bd27533fe9a594778935c3a04a72bdb71862ac9b4984999351d461bde5063c77a3a39293d08800fea9ad1a8b2224fb9853b8c723465f84da0bd6b63d42e37171a0633fe275f5ab2b677393f86a3a0f0b1d738177162b333ae34409810e950a12507cbd3fe5b533904090d9b6b961c1c2e85dedbc4d607ba5c6a30790399bf760bdd1800104fa4af58c561da23fa53035b8e1abf1497e89799a96ca4f18cc73b62c6a11f8537f95b5671c96fd12527865326dc595c82ccb96e444f3a1223d955bb2d45a7d4079a9a04e7e0685fbdbc133c2c094d8a3adc6bb7e4085e4a3b6de32415aab4b7c105dfe2596bf38b0f76582f8d19ebdeb786f4995a4bc85ac2943b99c099288bcd31163d7ea3405d5ad53e335ad262c979870251bc9a4d0b0f3c27b7baa5082907e0e1b8ae12823c2e1b42f8642259840bd16a1e861a44cfa78bb67aac52163220baf6b956425777e9f63529283316ab073a0066f53139a052c1d49cc70b3d343c46c3d90270f42013095336f07266c4f9643c08381de9541cfc8a6322c1658b4a5f30bc45c62759b0a944dc656eadb172d60b432e0977f4991f4d236c78347372c01bf6baef91c48d9799cf59c9f5ea9af3541a924facd91b7795e818a0752019f472ac1d9c5bd49b87d5c9bdcf7969e194eadd199dc0642c7271dd4c30b57ab0dd4c69a2c3b52b0387ca505aeadb448b77bceab3c0c37c23149e656f61161df673f05f43ec1aa7fb147a33ed091a890213b24473dac467fd469c04ca609c11a32e94796cba9caf578b9cac3da6591843241dc326058041833cba7bb0412a3bcb411660c438c9a9e00936f00722825b6fa8bc48c390db023ccf5ca01c30b3cef259f8ccb3744669a76054120a3430b9b0f722663f44b288b88a20c60c8c5661d82f38caa3aaa4d93c74e522cdf29004afa18c3031cd22a01de066e4e081aff47c2c8610c633922b0056648069f2fca1bd987560431624c663201155b76e3099a630dbf4519e300a7d2eb4f1b89c7a6763b19bb5a50e59f88470ab96a18be8c8d722973c76e6e5db633c5795a4885e559f736b8dbf8bddf5f1d804ee1a695b62defe805d6a501f096559003997a22294678b79f1cbdc7f923fc3adb54c868736db3573fa00f74f8a9a597cf03050b0c21a086ad2406397b56c25f15c779a97817f27e3c6584811a16f37b2653dffc58d55a5a6a07a9c6230018e1a1043c057e18cc9894de756e2ca9b597c824dbc027a53670870ccdfd4199a159a415a39c774c05d764933424c11f157f6e8ade5bacaba4642de9b17e57f6a6db06f5ee4cdfc87f6025485d895d1d66656a0fd9ebf6eb297410ec20714a3b0106ad6421eaa5053674ea68efb37dbb8d582327e77581311f6587d47fea0889f53a12a586f9b9991184c7b62984186a243b369ebef6dc43ca9c5f72dd62e2777b9146734e552469d9b95e565861ac73c08cce6b0783f45cac38329208932e4484c2a6e5219bdfba1f1031b9155c365135546ab9b85c7ccf6598c6df9f8ded6769d5086d42650816e6fb05b1da187c6d77cc3b758355aad4b83ff3ee688e22e68746750e58786eb5fc3cc78ca90093109a74e1994602671d1c17daf2a2a71708a606bddff3bffd53b20e3fcb6c1860ebf86ee55cb4dac7cc2947b869b4a53bca69e03ae8e75363fb1e16d7bf6558e21507af0dd7e086be7c139f6707f56ecdfc5666c5577cab7c01b0850fbb371fd63b8905c30eab6910a5ae030625f11922e212f6c1e09c66c099b287d0402b087ce6d1dca464c6a013cc722688ef3b918ca4ffc7df284cd0168d8cec7b953fa365b8aab2962136534b1451b352579471003834f899c000b6427a9aa5e59bbf66ad01b6e750ad23ed3f6351a9be626619b2f305f0c22ae66cbf2ab5320bf367dec315520a4c2ffbeac96b20b436126267b64b7b506c92b5e9dbc08ae3bd3c8d64907c3d1c3ae32894e664b415d0cde573d731db1f643544c8997cee63db10bf1c2cf7f7972390d507253af6bf72ea2a5031b786b86edc900472887ad9d6f323e3c9dab0aedad2382b4c44d77a8bb86f54f1b893925096b836ef4f8560de53c63d132dc41af827cc3117dd2e72934faa3acf0457405f9966a54062721e269e7aa7d8aad465d786436957ba6ed0b076206ab5132c4b0029cb29ffd440789e6cb36320ab4200b57e5e2a867d39846cf425071d4bd551dafdc9d3c9807da1799a22ccc93a88e56da4a587d77180adde3eb8dfbaedf8ff25c7d2abd5eeeb7ffd74116d1c8f2cf68338613bbb36b8ce36c7f5bd783dea88328d2b6c70e345207f2294c5df4ab70c12fb3a74a726bd78c8b308f336efe8a315bd1ef23609827a4ade8d273c0d893a9f32efc304d44cec52e1715b826f395fcc64892209f4a94d35d080c3b8abe66fc97ee6d34de69d8fe5975b9150fe929e1884d7930a31cc0414b22e247e788c131937c879d8ae324d00cd99e9c4efcab17010dd413cb000d972d4330a08228c338e07af4d281c6487934167a93a03672af73c607ab2203bb22385dceb18424326fd764c2ef9972af2634c5ad1e504c0177d6407cbd66953fc88030faace82662b1cfa02a278d5bb7b21aae110ebd4b10064d4a6720053694c593aa9d41f9325cb141e646e65b40cf23f29b5f7054431af481643940eccb00e7116a50026d15f5b7484f057dfe6a6c8d1198fe52a222a345f11450d0a78c0b23a442b9a7827d9ae866502b51284804b7dab76acd4fa6b7871e1f06988959a8165f52a5a68182cff8e54a0e7187387a91e74d57cfc62b607c1a0674deb5dd427ca23a7bd859b62fef0b8a5ebcb17321c86ce3bdfa9d2dfec73ce16314a4bf1c9455c8ae31ffe102090bb61dc08ade70cbddcd01a4fa9b245fecb92e2f018219c4ac3506ec9e22d69f7e042f7519f76b8e5cca1ae04259cd3a8a084891567bf96f55860dea428b70306e5231f100dba873053ed0da00105f8f0e24b32b144c103fa354ecb97362b744207e4ef8a8aa4c182a55edc8216723ab7d6e9d391058482c4b1a9c6d553423ee019590ebd42c7cea8340dd63c2e74d50f64e06e9de47a7219327f36cafef48d86c2f378d4c36b406c34db1e62043dfec4aecae4133bd461a10cb42aef8cd8171f31e1d16bd9e6310ce7cb5a6b918f856c58c735829ce1b2cddfa8eaca9074e64e4b9d553c8b54277d8237813bf924b2eaf4d38bb917bd9c91b543d66d018216c09e02dff080986ed0837cf882b2c9db351398dec465eca9102c66f93dc1266e468e05c25ddfc0069b302486e9ca2eda0390ecf51afabc785fde8f6e645b7568c2a8fc151dac053c4722f685687c537230d04efb7ca9c9c609e3cf840d5a84c460ce367a79b71f33d557e9a1826db30cae0cd9ee828189f1aa51294067900409d8506be1cbf763785cb779e59d683cb8398b80afc389df4b8768c0e0e889dcd85bed3a33406a059bc062d995b8727a361293ab2735fc8090f186f8620f2a4b562aa08c9cc5834300bf6bb75d9d41be77fe31a9768646124c00bed5a448ba8cfc721fbd0350cd4b6f1e814c70ff24a9d5cc07d0cbb23ad547c26592ed26e81749981b4b53f44ae42299b382a40f460cf13e7b806f760706472d800d73cda1b9d7216180fe9c0fa0f5f11f8f585846a964ec2c4455c4c71419e40c2146061f3adaab2cf00597e03835a5a1548a868cf656c872d767d61600e2b73bd15f6eb0ab01ec31e6cb488b7b8a9011f8e797f735659d385b23fe52c170e7bfb976dbcde2780077c8a63023c4c7fbbb894815a8d0056be41cb5a1d0396795a248ae7e48764dc03e26dd4c67b490988c684bd1567b3fdc9279c8b6ec41d04e6436a263b650f2c782fb5334cb66bec5b80aff11ee57587f6e2141740b859c4c6d7823a44d2b6bef3d48f1f47d9a55bfac299255328476e9a1d90e71b5d995e36906c19efcb350fde671e7912f4f554481ed111b2d66c22c4ac48e66a079dc75cf64f119c8f32bd8b83ae135cebce37e2fc126713ca665b888b01a61149dabfdec95510861aa2e606f6795edc2dc1a0d7b5039e9badbe04d678ed0dd2f4862bf009c051f3e86563128ea600f984b2d724f0941b3e1fe4129645fe4f31d3679435f3a283c194212b4dc07abdb563ab2379eca2ed9ab14871f8c3391062c7131454a1ea6443e4a53523f4a3ac8b3f463743410cc99c08b30e6636e38a3901a53191a701d28dd5d2e9c48617a717d62c98be8b73338b16dcebf560075ebe4cbf4e28ee4f3091693251b0d1ea42a5cbdb2a9bb7a3bba377032df1c61d7e2291fb367d94c6ef567ab7284a495cb5494d525f3a33acfd05e17ca289cdd3b382e0297d20d8da99b6310644869e872c9bdec16690f5ed5de2b09e48dfaa464d9b2e68a5b6479d1738561e201a3744b62e4909ad3f3ba529f101803847a96e36192feefcb0ba648e73fad2df55d932625ddac0477da5b3e6b580ea482701ee6f54463cb5e01a4ee7bd048e1785e4d0e5a18d0676ed5414759e4b3e3cda358ae5a52a371a9351c84bada6306cb7409810ed363b9b6e7832aad68fa2338d5e3021f6e5bb61350af6c3906fc807c2ded9cd1138ce052c7af5ae78933675ccef044fe9a3029bed181630f9b923018b5e05613cb618f68e99726e2d6b131950c4aad3ccaf3d569db5e08b86b8f6ed3ea424276b5dba5005baa1b5a3c818d42bfab51bd4922009994cf4d33577f801c6b6c51e556107cb32f9e0047f0f2d55a9b60f109c5a92bc3b336df96642ef8e7a6d5d71531be8b137b6b8685da7e5e4b6fad42998b4a5ca78fa9e1940339cf98d5c0473cb52be32f1f3fd7d9c0ae07818f281c91c5533868666ac44abcaaefa5f08c881f4b3c22f2ab85c1d16904d9a4aba4bd84f89736901c1d2bd3a8412f4f1b437a45e8d318a5b6826379ed3bba34abf8a0c154debdfa24854a82be81ee7320a821875bce507f6a53ba79b7f42987b3aa35e00afa11b7bb1251eda6a4bfd4b23435935c66034c6836ffa96555ebff6c54a0454ba579aa09782a092af54d325fbe37107bc880d3fb04b79ccd435803fccb4fd33e2b902c9ae5d66f4b84d688c7049ea11f0d0486f40ae63c93dd403f8c83295ef3d480402c9a90a281f13d253d89bdf4e5a94d21e080537a692f69773427ef9282e25d2ea529257c04b5570aed1b491d1903c745d751b9061397f37eb8b2151a87a7cbbd0c4d62e270ec7435b96e2491715034e0ce3b573a42c1b3cb7d5e315d38125441b1a1863db413e87c831aacd8338b722e4507b3e23fb5e3a34510ffe8019c6564017a1ad6e7101596c20cd62d385fc8b761f3156cfe03af3ba5cebd26372b5f36b9ff4628763dddca5fc8d6d02ced66cbb644a84f9d674951915cf414e0560e2957cc3ec69b92e7f2bcfffb149209e530d6b67993baaf77b0cd15fbac82207d49ebe1f6cdaa92da353803e17f847c14b4040591b11ef79e32a7fb1099a8cfa5a862d04bfddf6723a0cd7b81761eb5ddc222536f3b4d1755e712e979cefb6aa07c4b5f795d195a860633e1dd65dbc92ab2e14a3ce8d2240b091aea25973993137c4a53cee16a1d4e44dce32df0075b5ac475a76ac364a331666d519008dfc68355b07e2fd779d13beee6d1e2c439fc196af227be0980af755096964b82fc4308fca6977671b5835fdcca9423f9bd41c4d767b2ce14eb335573ddb5516147f3709692b93425e0a90db4cc06d7cdb84652f7f4fce51713a4485d4f1a86e6d95612c24be4c31b961cddcafbf95c7b82df6b241aa3cb0f50ddceaaf6e03312ca1b8a0cbaea9a631de49a42b806f2a4afe567fe505485be0b2b599ed1cf8f244c8971526e58bc5354f61d30b65068ea06b406d3ac098f084d1c6f1e8caab5b1533f2854360195720b0245f5681d67e3c5f9a8d6291e402226ce337c963f8889312818a0190931eb41868deaf28154a4c9edd3b1e3e64c3b39dad285680933ef3154de79c22f850c28ac42ecce3e2bcd2466f62a6bb359f57c9585ccde4a0bf028b9dd72cc588c24585a2689be389694dcb333a1ea6bfd63503677771a5ca9b8eaf32b3a26086f967848ce9f98a3618516ddd8154f0ad6d4830f3215aee69ed2237d20f17775db5c5da4d01ee6ba3dc9b3ea378c0f89a9ffa8bc9ee2b58d3cc7da0a8e12bc20c3c02b3e7f085d4cf52a0bbba18d8fd78502bcb913b23ec27b413f0b796e2db7fb5ace4243fbc2800a5d7845416d0c0f9f7b6a0e1228fb2576d4a0488ffcbf8b28d12a7f2f91d34afd626990c481d453bb3b1ea8837498c86177d8775701d206753c4d64f01440ab8fcaa67ca2d72e5828eed73de0c917c1f9f9740dd617951fdae80a02911e6379d5120dcbf582f9dd3a835fa68132d434693517b26fe3f4096473f5af7f18a4bb2a0f2751f1dabf3e10133270cbf2e5e069f3981623652470f74d640fbc5bcae17f9a0118266656b915e98c1543b2fdfdd2f13515571b8ed5fde5da158cc657dc8ba2663e811050ca9ce8900cdf6c7b3b13befb0966b83e70c735b11a4082aa93746a379ed24f0cb3f5caddaac428de9f708d217901c16d82ee533300fc4113bf5562a0ec0a6e8be7269d4d4be69b8f7c6e98c51d987b870c2386b2bcdd1560d97d1ad34b85a9ad9b84187151b4f1229f45700e52fa2e6ce4fb86b5aa9808de44ca2ab9e977880bc869e8ebd776af9ea21d123e927114f13320bd67d42a4e2c1cd699cc7f1900404fe79b89dfe4f9f91d7dcb796418a0f8e75c1a4889c9a37679d48286bdb7e74c28d71967ac417c3eefac81019f42833b4170349b74b4c53b4ac1da6102c5c4a5994d5cb7aedf670642aac3e1f1f48076829b4484d14b9a67a8cf077309df1d01f022e9e06f24c58872cec41e6dd688b71f0f46c54e6b5ddd9ef021a01b9fca08506a496a001dd2529269457967c3adaff9ce32726c2bbe7e077fe3073a9ed57d0bab2f67ffbe624e5ed3a62c08a3510f12a4280b96c47e5af0a21ce1451e1f309a72ad53b3b354c728aa9f1ea8d3279b74a6e0dd711030d2fcec68db028dc4d84aeea523b700650149392c35fb17ddcfdc14ea0870069a89117789ad1ad5fc207337b79945e1e5db0bd328cca866ca441cf09285d818265a7bc6418e8d79e50d94a26e07d11169ccf36cf8e8cd97b43a841e31f3802e4e892b2469664daa3f4f26c5a757df373f8544e79ab43a91ac2843d0736a412e1dd4e67d5bcb94a9965028e3fd03aa3beec111938c990ef6142fcbc00b6b2abe75fd347fd55e46d9e40058cc2fe87038d3625dc6993561c06db9700cdb67757d2502434aa212080c66731123adf88b01a8a0385b5417afe2db553fb5f51fa4befde8b8dd449a3600c330efb026bd520549a4ff5e501cc2b5e2b622248a2137d1da12b8e9c0f5007722f24fae04693995964d6949e4135dd50fa1248df51589b54694c4111809a6d18feca48fbe775d89007d46515216c02d5da8ae7ca2db9a58ed95032531c0e4ebe879f0040ffc2cbb95e850259d6031be49fc389b9c148818ddc587222e19ba08b636c2ce8d57cb7dea7b12449b913214c49bc4d559d800e978c44c932fb847c64d8a053daae535d39a7193854c6e6e328d0c46120dd08b23dcbba06ae1268553e02dccc92e8f609321706e323b82526a94985ffde2559ed500408beaeb2294e5993328a1651dda27a56ea92ff4184db9ddb35a17deab1fbdf94f8e435f48d5d14f91f575f2def97258e75c2f116e210a2dab2cb5b8e1dcb1802a7711a8af33c35bc992148d937be8618402c1c8247d3fbcd8521d10cc84257d36174fafe111a18540e51f12c1ada23899cacc03fe910423811f99e26c7c9a6a55e0a97695d52469641f2c7950bf118b2e77c9f2e118949c46c4988a35a71815cc716589e9c60f5ba5a1a71847367d34dec233011fc219f5e0cc1db66ce536550914a8db55d12bed9ab0b1d1f20bb69c22a88d8e9a5cf264b6e52d5fba64f8ef33f03412decb38a4e5e1a8ab592accee512d45e95a73643265065aeff7fa0c4b70f50e21221c5c740524eb43d04e8d1508efe7507da01c5bccb3acdd0837425dcb37258bb8fa00994593bb43f2ccdb153d52bff5688868b1a7fa1e5f2402372dcce70ee4a9fae0d5410638db323405b9b702761ff2230a1202412302d6cda78445b91cf34befe3dea8abea70937fc9646688cfd253c7f0ef5683c0d6002adb90ceef5f0a90e74eab8e063c8d1f32c98b8223358568700ee36662f1c675a59e1b696eee9a5db66551529cb33e823e4271b62819cd584901fd0fcdf704f533f94b2b3fc554241e03a1e576ae37f4d63d547ecf9e35abc8a0f5d0e95fd1964ece849ca8932a4ec79ff98357ed80e93a75219d309daf23ef32b7329c2ee492882a8dcd1afa6c7fec48efb221e68666db514fab93d001b5e075aa40f8b28c82c9913906d8a355e683734c8fdb823eed55335d27fb12a809847b8761bb2bef3628db5701f68e0e11947aab8c79ef554c0d827945728079c8e2664f3c76dbd8215d41101f9bc5ed6a692c183c1b8e88b3c63954c80fe3540876072c8b90c51e86d228f56cd2ba21480e4894d818a236bf7ee06431cf877ff8758eea31eac2544498d8edd85895664ffaff2a4ee4e9b279edf979126efa2b1b41cd88bd3960b3c886fb68e1b553a2926743bbab69488bb14e172394dd45e5bba870f32dc6c38aa4f60a01498df7c4fbb522c8bd8baeeb1bf4ad851afa464df3aeed12b9855288b74ecddfc9a8fc81ba9af5fcb24d87029d33044f5f91b2521d6028e1e27580494335221a263112b6d98adad8b1cbb56ee5614b5acec4f922c8ca7cc53b5220c15b4a2a2fc482f479823d705d5cc52b297c506ff936e0c0fb060282a4a0ecdc9b8b884637f010d9d72fe436646585d1d906cd75ccc11984f6e701d6630e3cd86707687a7dfdc372cdbe4fb912a317c4953586d8e7310c10a9117a6d3b058f2db51ff6e6a039607f5a5d8e1cfeb28ab1331cd112c53cd1299634305e21f812100e9b2a5d3044766e6a6248c43492e95c6d2c097d1b3ea860692ef1788235e956bbe49b516d6fb240835cf8228a419492db10a4e43fccb2c60ddb33dba58a72ff87ac2151aa58a06fe425436637a64924e20310398404d7059fa7fc1cc0fc5013b283c581b1c8373b94a84c4ef4cbedaaaf8e1e4020ff438df8e46c626a5281e058b4bacf1731b5a729d0046eafc353b34df24523ed932d888453282c3ac1800a9544ee3a119a96785fb1636c671a0d61e1d642849c37a0e290e4ef06e41324787ec90afb17078c562e318538b3736d4d5dd0c71a6d20f4678f990ff2137554c02d334a746073a49da38aa870c7d0cfc5e18d969c6a2c8cd11877d100e5fbbabaa5c6516d2ff92f49c089ed6a38220110206eefb6490554800b88484b147fc88ea5cca9b86d8c9f8da4e9a4c54680839f1bef6f4f40fb39a6095f40d863cf4ce9ac59546eb40359b7f4b9fc07ce10cb984f167ed4a83b35da8b6bea74abfe12ba32d0a8e530af8b609a3a5db821081f9196aaa9b4be0491e20f866ebba098fc614aeddc342dffdbaad7aa568a7c74f18db32bc72030023d5d8a7740b5a064de47bb70bbefb5feaf38096a67de683ef15ee0ea411f60b12070cd7d5e399a3594aaae9d5adb67bbcb9b668d909967436914e1e148ab47247ba5fb9aa868fc5e1ddf5c94b009aeb7628a0b3f94ae657efe54c8760072b5087cb507a7b9561d1f807300b2a46dd40caceb2f3d6617dcf2a57d4eaa6f381760f0078343c8843899eca7777c7e7da2432945cce5e1d554068b4085e81c752d671960adce5d1c48b9e1005814b057e0f23ccafe90ea33f625610b1e20c1039f33ff8e819a6777b479e4fb7419e079fa6186126f148abfa2b05b68ecd00e73c1fb1cc2d02afc7e873564a325ebdc7e81dcc586d61337c40d117f95672b72c065fab96856036edc839c470f6d0cf3c0d7ab992e0cb48c8e3d603995beb2f9cf23d1273860742b8828d61c48bc4c8b4dce2dbb5a872fd5f918412c7c5f218cc3232f436944cad0614b3eb7b8d8fa36cffc74c0c7ab946b3a59adeecaf343ff4e6ae7bfce79d070e20cf78d14500fccf793202e81b82b6350ccfe2ac935c6a9b0fbbbc2c5523b7cda7dd09daa72b762c49fc0b12ce2a9724942706bae31e0d04f312d3b05643055aeca7f1faaa96ca2b0b3347507a6789a28e75868956380909128fd860fde16b71d98549246706f8b84f557fe28017d5f5c76b652d33432ac87742439df835fe8003fe17939ccdb6a82053066bdd031ed71f81160ed652b971d81d2bcee16293b75a086b6a66fc2c7e5080e3d1ce734c83008fb8113ba9b73bfa2a84f41f8621a7971e21964de0607ce5f9870b58937a318413c6fb9742b87f81006e5244a39a0b729f3ece70deefcc64540cfe9d4df1e29b5acb038b1d9fb72d2264200d5ae360a526bb225646dec96511910e2d57e2444e0a7cd9466f2414f9c0007a5f97f657fbba9d0b6a5ff0fd316bcafca32a31d3cbf477b52f0dfc1ce304a8d33dff8b4feacc801570eb34469440ec97340c31c1e11290624a91719456ba3caf9704833b9a12102db9dc6c03beaa9fc31d4944d953307ea90783ec41c3a4407c812c10607eafe0daec50f69d231a7f247171fec47a9f503fd32f11c9595b1ce0d9da8f880f99c7d95ada154b5ec766188df4c3842757a2b91cbc206ec0de247146f53a35d086f8da63315fceada18764622d3774fadd24d9993b583c5afe90248eccf3a98a0836524fd4a05babb03b7987d9e0b77aa0a96a84508b2e857ed8ff57d0a9788a770944883cf06553f79bba6544ea0baed2bf38cf5d8b8077bfa5740e8fffde539a4ee58969262a5a853b14c6f547368dee4247c752635bdfc0bf9898ba62dbe7e4f0487ea1955934b5c00ba54434e055794c5ee73e7f1babf28658dee09a5ed07df4aac12ce3943b72692d2520ca918530baa9429c98f2ea3ca230033804896dec58241502801546d3a52c999bd93bed1c233e34b6f506850191d68a62fb488e9381915a34c1791a08587ab285f05b0a6e19a85cb40401719df02f24bb8451578c34c3118d52ceca31b6c30be719dbe133f2d7ed084c3a8f8fb1bca7549d1fd76fc5131bb223ca927a65cc3e9b60c144f979f6a8407e10720bbfa19bd27cda72250085cb90157ac52950de48b7ed34c4dd128f20a0265096dcc8a50b66232f70c4302ad62df3a5861d0fca4537c49a3a277cb237e55a9bff3435207392aaeab749f11b225a2da35ee19264d455dd5b137e25f3e4d7c4dbb7e639f0329306c26a41e15e3bbb03934d5dabe56b0cabc53be53c613f792afec34149b2029915d0d6a3ebf506d60534f8685493b7f52d8a43c0991f3b6b4f13f0916d7910177f9f30abd632eaef3999937c20acc36713d4220cb5498b6398817ad9dbe8eb67cbde0e8c5eaf5b5f0f7199242194516385db8e3f0b148bda6a9dacf6e54605ce30bb59f9174ce75f5cf39c930c47d4ec013a6cf83067f0721863d27a3290ccc88c73a1bf29261aa6767601e3cb05a61e6e3ecb4d47657ad7aab450411f458895a1ba102ae1ecf499beadc877d8e618b36d1c759016623899564b310704eb0a33511884c2f9a38745e1d622ceb4b33061755216607c89900d366d5c979fa4cb678c11c446fbacd04414e7dbad4ee4f68d4f3fb3c84b2c9fe096e9597abdcf21bc7e10000000000000000000000000000000000000000000000050c11161d20626bd6466a94d3117ea25ddf8a48c107766758fc0d96b93a105455635a35a8237dea65ac087eef67eef2b3bada6190251d5bbfe87ec3007e36c1e582c79a3805";
    const PIN_COPY_PLAIN: &str = "01aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa0180e2cfaa060133333333333333333333333333333333010c566563746f72207661756c740201010101010101010101010101010101000a566563746f72206f6e6516766563746f722d6f6e65406578616d706c652e636f6d0670772d6f6e650000000000000102000002020202020202020202020202020202010a566563746f722074776f000000000000000c766563746f72206e6f74657303040000";
    const PIN_COPY_SIG: &str = "ee1345f4b4fe04c5d808a4639c3b0b312aa6232589acd432a6ea1d52b8b0036d94cbfef00d1bfb15e4b08f922da3a8665154965a623087d20a1d925d396071bd7cc9f2bf1cc6c54edbfadfcb7f7bac46de62c3ed1bb9cba6a8d2a64331d98577d565a4d472eaa31207877cf81188f6a8c8a0acc049aeca03f7f723c740a3e69afbfa902766a51907241e3f609a7877fdabbda33d59da3037b91821d6c5370e0d23ed3944b4c1663475c547f38fd25dca72a83fb5436995fc999e15d5a814943e5f16f6f9f0b3479fdf7d627fd44e21cb12326fa598da7b94775a2c45cad9424fd83df1e2ed0acea26fafcc999410a4556a8c36ad9bce8f323c3f888003dfeb1961c802647068f71935dda278840ebff3b79c938ac6d089fae14f76d8423117f92b6a16dcc37e10bbad2cda05d86a62a94dddad6068c1cdaebb9af4d06cfba583aace0a2481811a5a829df67efbcd9fe06387ea93edb6a20f546d8895431ccf88afd6f08be9f08d86af05d145f21e94827090840711cd9163f5989db57e426dbc38b87d8b03a7c6311c07ac1ce4536e6ce284304c590d8473169e07732e0ca41e08f57f031ff569815ec57c3239b564bba39a20e07d42bf79f6508004e9285531a740490e513767d299fecd393ec28f6f5b882552898c9a1d5dee90eacf1cb5c6996cb1709dc411994dff9960b020d3a14818096034e8a0fccb69f690e23ab2d40799ba8cc21a17de5e3a88c768b4f99afa7dec0d01359f701505477683d87b4349d775a42a5ed944a3686fc1661caf9d8333390363d7fc65b5b46d10371654190890ced7e6ee4f1e56dd5732ad635d0d67f21c1c6d4ba1771fae7f82b5ea9280609f61b48ab1f136e95c5ceca2eec999f25fbdec150056e58874ba6b49cb83750bd0ce3cd23d7fa25b2a1529377d5bce44711a992c5ca4c8839913bd43fa7ea96ddbdcd8aef5e47f08dfc309ae54fde9c57272d408382dc9d388dd9d9b67b94e67fd6bf97c8f8dfb7f851090a5b5c2db9f7ac4aa11c432d61e0bc1368468f8189e7756311c9fdd3f3aee5288ed8e78672c5880a09f709fcdc87c35ec6c480783197db2c0c67de6a83f0b3a8a3c91b53cacadc413939781556cad57451dbf32c6a2443a5dc7e727594fc9ed99445a7eb9553b047d4f742068e1a4946dd16e1c0f190e1d1a4122e5ee6fd0b20a47143251c8553d7f0be11beb439d8415c12be87a3265de1cf85503935fc9f6514f8ffc0a46af5c3f0d49f1dc2e86f88484a09431ab23e39ec5d57fee72307a17117773fd596c1d28b8bd58292b2fc825fc9271d19e7715179110337cc93cc44fc0d7e2f08122ac197e705c070300ba270ed9c47475ad5e3b2da85e4a4fa9290b0cb53ef2c74d55cf820ce30d2da4bd9a01ebcb3cbf9a3fde03b55e46c58ff92ccad45eda10de02446f099580d8a650f0b87ef3be95d941ec829ee5a21cee1598fbbee18619a5d2dca9a243f435250171fd92e92daa9375aea08009755719b094dac8aa8182cd4644e1076703390b1aa114e79d453429811c17e4eec3ab301f01da84686c22f502357f088196543f90917d8452b7d7d95ff68d72df5a4c69cf55d0f45c78a9fcae0d572a02c97795dd02bbb58cbd8503658a655b5492eb62c44e4793caee70d6c3af49c33d02867adba118e70db9ba94b286356e68f972bb5bf68965dc2b95cd8c3c237379a862040b968c109b3363f3693f776685d70f31cb45a8748ab022e06becfd8c521dd19e53c63e10cafd7dd0f1f203d4560670e66b854a0241921e6ec3286ddbfb3686f0b52184eeb792f536812b136afebdd9b5b4cf036f7a077f70db307a4cfb6b0409cf46d966952d7ad9d0d6c15e453c5b46bc7bed2d3e2514e5c6ca003db7eff9b40df6ff7bfc702ee91752128f3106626962dcb0172c50f31f2e708901fe13d1c79beb57386f11f38bf2c46b5665f59d62f66b51ae6a5d360b6f624d03fdde19a3fe9aca386aee8f8d9a96bd1d65a61c2fef6e97968489f7205bed5204ef5c2935ad82607e2d29c1e3aa8172d015fb9374947483dccdcb54a1cb3ba259439878fb54a94d296999bdfc6a77c9f892fc1d184c854c48114abc3cc0aa593ed836f2d258dc77671df26ea925f85a2b0ac697178c2730a4062d14cdfa45e6039bd61603176848463ccc146e64d9a3935fbe758dfcdd6e15eaa500722480e2bdd20f3d91a5c49b5978b75db29577e65eebb863de178fb7246c2770c6ba98d53969f2d977c11d5905b21d62226c606a04aa89f83c96e72b401af6e3263b7919bce675bc7b517bcf0d8ebae303246c6ce1330ef7f58951301ad114bf5bad52a2be5a374f6519f745aaf2d77fe441a07664f227fa7579db093e540969d24de8cd2239f8623c56f86a605cc08830b5aa1ce33312371b9c30c05c987c11376fc78a1ba293dd7dc939afdc73c41eddbe6c8d368906e0206dcadd87fa1af4387d8a7531e9e482a366e9289ff309a909714e2daecd0f0024fb302b46213199fa47f7f614c835ecd083822e3b23228413604bc607873f512bee5272f44726a4a6c1005dd45e7c2a562a5abc282f173db86757f61d20752b39384f0e280e7a535ea19787822fd87e8bc03a56e6e2bf778db97080792ae6891f34276d6f8e321ecf8b4ac1b4747b2666518ffc626b20e0d214f637dd1e1e6b5a6fbd1546d831bb9e992be6eaa1b3f4a128a1fa0dee5c3a8133494552bfc125640cebc43f537227fc2a27027a753dd75179e9a14d88303a93c790d14fa8106e5a7195299b9fdc3fe63ff5c32af055b7866bb201e34cfbffa8fb623088a4db1e16dce3c70613f5ea92e15b73b82377ca1a5372459fc72b143534e9ccce41fbb86e9fce05c1e73df9d8f4350b43f96c4619f05e136c846afa717ddffe487131f656aa66f04908d240de995b8125b96dc859956eba6c2b5a3699f2d5dc4aa388000c9ba580ed5b0b1b7e97a3e2b82c94446b1b3888f52b07c7200b9a03caee2ad6c398e200da311f39aaf9a92081bfd78e541770c0946107967daa41d9123b06136e40505ba0b848f1b145d7d227ddb31172f19a08ca043d90866d7213c74d04956aa9133e4646099bc210fd67b5b85644a6bc5221fd28bd9e6e853a8938b4b0d0f2596c07db6128fa2ac1cc2f99c154e7e1a9fa62a1daa1a140e9fe541e81cdfd6bd051fd147ff51c268cbb31ee484d6fdcf9dce966b23b71f4f524c90622f6039b007c448fcd8023940b42628aa0fc0c5cc10b4aa55e82c596b0ca452447e276e1428d071599dca6a95da395ddd0f95f5b546cc6106ad17c6c0258e3fb390ebc7d50cc6afb51dd7ad20ca1858b62027868135bcb0a37889e22265015f46c9e792ff7af2ecf8bcb229e689f49492942d35904d39463c513c18573126977c7f5a2ba8c42956f349efac92a754817a5f4033b85c33d6044c0fdaed1a3a355b47f2dc009aa943a065423742020c7deec850926c2609d41a65444829287b2de098c5c94a21482fec6e74e844af183844ce5bff09eaefed0b3ae6ba17595fe7f4613a1cd651f9a608c3e8dad7e500c3e10ea64070af852a0e0a2223c2c61b26e6ae1e6eb90b3eec8654507530255946c2e94935cdbf77e255e4c589f40ef38c71affbfc83087f271459528ec6bc9222e191fbec663072ff0fdf8a062dcbe451f44b98c6c8950f8df7ecd43e160d227a20debb2e85868e6e4dd3fa3daf4fbdcaf6b26a35423f6ddd2970a0001ae5fe0f66d15f5bac8e7984b391affeda93ecce38c45ab1bd3c1557cd47a0793a7a01ef3aa7c570cb25a7afa81f9059a87bdf6c2dea37e7b8ee879678c4aceb950b1ed5d38fb738a59ab9bebf162fcb721921a6fc848bc478a506b17901ed2c37e6af4a48dda3a7d1446a290a1db146e6ff67c7f94243944469bd9c370370b3aad15872a4a3c35231941515f542c7dfed7ac35411fda27e89ef1da1bde041db052712ecb3c0f4ceabd73482e5484b6814181c693bb70f5885e3807b9a730bdb2c1c1569554b6803e13ca9e6ea6b3e2e7f3d946335fb1711b2ee7ef235e3aa085f45ae7eb5db8e5c6b756c94db4f235314e7d7885fdc0bf9567f12be463719f89db6edcc5d61a7d4aeeba7d5f09cdd249a158a6daff9d4351c75d79b3663deca52000ba872493add0a17d366aafa4c6dd543a6ec5809914c0c5af2f43e52b37a3088f4e20c9691d837fe38598d47491934f9e43c68ed1c1779da597f3534f35f46f7af0c3ca4a076721b88c212ba768189022a7788de3ee5ef324b399303fdfd57091b16851b726b1e15a968a7914aba418650a059e34a3d34643f5bf0f0f872252359079b22b31f0820c7a44421e147000e8efff6d1308693e1d4cab3396f4cc1a6f782a8c1a84e6664b8fb40cbd3b8ccd2c8b946a9bb97ba8ac726c43fff26bd53ac7b53f43a993aa22d97f1409c75ef964c7dd047a6ec662d94255397fc8270632bb391c2b49d60bcf95cd30cf8d43cb5d053265194d9b3f685249e49b679d2f49354d3d56f9689f461811eba36ef6371e6f6eecd3c20e1d7eb6a9b6eefc97acf2bfcce520bfe568749ef9c3af3ffd69d6ebf25cd9b105aae5584edef9293e4a4f7375bccedfe5264c64a3f45166a7b3b8fbfc10132158929cc2076c6da5aecccdd61a43535b858eb3f8000000000000000000000a0f161d252d9b4bcdde8594cf7c949508a519c99cf7fe807fad1fc254873b60ff1e6dde51eab099aa20a7fc14fe1e7278e62f72df0fb7cc6e6c6b3147da75045aac807d3504";
    const PIN_COPY_NONCE_COMMIT: &str = "8b8b45463bfb9f348e5e24c8caa76fddd6b5100e77985561|b8d28391aaf1acf421ea1abaa5a04d98631d45895ec4c7bdaccfb1d40e64d917";

    #[test]
    fn a_package_from_anyone_else_is_refused() {
        let (stranger, grantee) = (Identity::from_seed([0x66; 32]), grantee());
        let mut pkg = vector_package();
        pkg.owner_fp = stranger.public().fingerprint();
        pkg.grantee_fp = grantee.public().fingerprint();
        let r = [0x44; 32];
        // Whoever holds R can make a well-formed package of their own.
        let forged = pkg
            .seal(&mut TestRng(3), &stranger, &grantee.public(), &r)
            .unwrap();
        assert_eq!(
            forged.open(&grantee, &r, &owner().public().fingerprint()),
            Err(Error::BadSignature)
        );
    }

    #[test]
    fn debug_output_holds_no_secret() {
        let pkg = vector_package();
        assert!(!format!("{pkg:?}").contains("copy_key"));
        let text = format!("{:?}", vector_copy());
        for name in ["password", "notes", "title", "username"] {
            assert!(!text.contains(name), "{name} is printed: {text}");
        }
    }

    #[test]
    fn bad_kind_is_refused() {
        let mut rng = TestRng(13);
        let vault = Vault::new(&mut rng).unwrap();
        assert_eq!(
            CopyVault::from_vault(&vault, 3, "x", true).unwrap_err(),
            Error::Malformed
        );
    }
}
