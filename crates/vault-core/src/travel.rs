//! Travel collections (docs/design/travel-mode.md, slice 1 of its plan).
//!
//! A travel collection is an ordinary vault file whose key is wrapped to
//! **device keys** (device-management.md 3.1), never to the person's sharing
//! identity, plus exactly one recovery slot to an X-Wing key derived from a
//! paper **travel recovery code** (3.4). Hiding it on a device removes that
//! device's slot and rotates the key; restoring adds a slot for the device's
//! new key. Family collections are never travel collections: the two
//! readers refuse each other's files.
//!
//! The own vault holds the index (`travel-collections`) and three kinds of
//! records signed with device keys: approvals (`travel-approval/<id>`),
//! hiding (`travel/<id>`) and restores (`travel-restore/<id>`), with the
//! rule of 3.2 in [`status`].

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::Error;
use crate::crypto;
use crate::device::{DeviceKey, DevicePublic};
use crate::format::{self, Factor, KeyslotMeta, MAX_SLOTS, ParsedVault, SlotId};
use crate::identity::{Identity, PublicIdentity, SignContext};
use crate::recovery::RecoveryCode;
use crate::rng::{self, SecureRandom};
use crate::secret::Key;
use crate::vault::{Vault, recipient_kek, wrap_slot};
use crate::xbox;
use crate::xwing::{self, XWingSecret};

/// The setting in a travel collection file that holds the signed list.
pub const LIST_SETTING: &str = "travel-collection";
/// Prefix of the settings in a travel collection file that hold each listed
/// device's public key, followed by the device id as 16 lowercase hex.
pub const DEVICE_SETTING_PREFIX: &str = "device/";
/// The own-vault setting that lists the travel collections.
pub const INDEX_SETTING: &str = "travel-collections";
/// Own-vault prefix of travel device approvals.
pub const APPROVAL_PREFIX: &str = "travel-approval/";
/// Own-vault prefix of hiding records.
pub const STATE_PREFIX: &str = "travel/";
/// Own-vault prefix of restore records.
pub const RESTORE_PREFIX: &str = "travel-restore/";
/// Most travel collections in the index.
pub const MAX_COLLECTIONS: usize = 16;
/// Most device slots in one travel collection (one slot stays for recovery).
pub const MAX_DEVICES: usize = MAX_SLOTS - 1;
/// What a travel recovery code looks like on screen: `T-` then a recovery
/// code (format.md 7).
pub const RECOVERY_PREFIX: &str = "T-";
const MAX_NAME: usize = 64;
const MAX_TEXT: usize = 2048;
const RECOVERY_KEM_LABEL: &[u8] = b"vault/travel-recovery/v1/kem";
const RECOVERY_FP_LABEL: &[u8] = b"vault/travel-recovery-fp/v1";

fn device_setting(device_id: u64) -> String {
    format!("{DEVICE_SETTING_PREFIX}{device_id:016x}")
}

/// The own-vault setting name of `prefix` records for `device_id`.
pub fn record_setting(prefix: &str, device_id: u64) -> String {
    format!("{prefix}{device_id:016x}")
}

fn check_name(name: &str) -> Result<(), Error> {
    if name.trim().is_empty() || name.len() > MAX_NAME || name.chars().any(char::is_control) {
        Err(Error::BadSetting)
    } else {
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Travel recovery code (3.4)

/// The travel recovery secret `T`. Shown once as a `T-` code and never
/// stored: only its public key is kept, in the index.
pub struct TravelRecovery {
    secret: Key,
}

impl TravelRecovery {
    /// A new random secret.
    pub fn generate(rng: &mut dyn SecureRandom) -> Result<TravelRecovery, Error> {
        Ok(TravelRecovery {
            secret: Key::from_bytes(rng::array(rng)?),
        })
    }

    /// Parse the code as typed: with or without the `T-` prefix, any case,
    /// hyphens and spaces ignored, checksum checked.
    pub fn from_code(input: &str) -> Result<TravelRecovery, Error> {
        let t = input.trim_start();
        let t = t
            .strip_prefix(RECOVERY_PREFIX)
            .or_else(|| t.strip_prefix("t-"))
            .unwrap_or(t);
        Ok(TravelRecovery {
            secret: RecoveryCode::decode(t)?,
        })
    }

    /// The code to show once, `T-` followed by groups of six.
    pub fn code(&self) -> RecoveryCode {
        RecoveryCode::encode_prefixed(RECOVERY_PREFIX, &self.secret)
    }

    fn kem(&self) -> XWingSecret {
        let seed = crypto::hkdf(self.secret.as_bytes(), None, &[RECOVERY_KEM_LABEL]);
        XWingSecret::from_seed(*seed.as_bytes())
    }

    /// `recovery_pk`, the X-Wing public key kept in the index (1216 bytes).
    pub fn public_key(&self) -> Vec<u8> {
        self.kem().public_key()
    }
}

/// `recovery_fp = SHA-256("vault/travel-recovery-fp/v1" || recovery_pk)`, the
/// member of a travel collection's recovery slot.
pub fn recovery_fp(recovery_pk: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::new()
        .chain_update(RECOVERY_FP_LABEL)
        .chain_update(recovery_pk)
        .finalize()
        .into()
}

// ---------------------------------------------------------------------------
// Travel collection file (3.1)

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
struct TravelList {
    vault_id: [u8; 16],
    /// Fingerprint of the current collection key (format.md 5.1).
    key: [u8; 32],
    epoch: u64,
    name: String,
    /// The person's sharing identity fingerprint: signer only, no slot.
    owner: [u8; 32],
    /// (device_fp, device_id), one per device slot.
    devices: Vec<([u8; 32], u64)>,
    /// (slot id, device_fp): exactly the header's device slots.
    slots: Vec<(SlotId, [u8; 32])>,
    recovery_slot: SlotId,
}

#[derive(Serialize, Deserialize)]
struct StoredList {
    signed: TravelList,
    signature: Vec<u8>,
}

/// A device that holds a slot in a travel collection.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TravelDevice {
    /// Its device id (merge-clock id, as in the registry).
    pub device_id: u64,
    /// Its device key, as wrapped to.
    pub public: DevicePublic,
}

/// A verified travel collection's details.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TravelCollection {
    /// The collection's name.
    pub name: String,
    /// The signer's sharing identity fingerprint.
    pub owner: [u8; 32],
    /// +1 on every change of the list.
    pub epoch: u64,
    /// The devices holding a slot.
    pub devices: Vec<TravelDevice>,
    /// The recovery slot's member: [`recovery_fp`] of the index's key.
    pub recovery_fp: [u8; 32],
}

impl ParsedVault {
    /// Open a travel collection with this device's key. Fails with
    /// [`Error::NotFound`] when the device holds no slot (never added, or
    /// hidden). The caller then checks [`Vault::travel_collection`].
    pub fn unlock_travel_device(&self, key: &DeviceKey) -> Result<Vault, Error> {
        self.unlock_recipient(&key.public().fingerprint(), &key.kem())
    }

    /// Open a travel collection with the travel recovery code.
    pub fn unlock_travel_recovery(&self, recovery: &TravelRecovery) -> Result<Vault, Error> {
        self.unlock_recipient(&recovery_fp(&recovery.public_key()), &recovery.kem())
    }
}

impl Vault {
    /// A new travel collection named `name`, signed by the person's sharing
    /// identity `owner`, with a slot for each of `devices` (the approved
    /// travel devices that are not hidden; the caller decides who they are)
    /// and one recovery slot to `recovery_pk`.
    pub fn new_travel_collection(
        rng: &mut dyn SecureRandom,
        owner: &Identity,
        name: &str,
        devices: &[TravelDevice],
        recovery_pk: &[u8],
    ) -> Result<Vault, Error> {
        check_name(name)?;
        xwing::check_public_key(recovery_pk)?;
        if devices.is_empty() || devices.len() > MAX_DEVICES {
            return Err(Error::TooManySlots);
        }
        let ids: BTreeSet<u64> = devices.iter().map(|d| d.device_id).collect();
        let fps: BTreeSet<[u8; 32]> = devices.iter().map(|d| d.public.fingerprint()).collect();
        if ids.len() != devices.len() || fps.len() != devices.len() {
            return Err(Error::AlreadyMember);
        }
        let mut v = Vault::new(rng)?;
        let recovery_slot = v.push_recipient_slot(rng, recovery_fp(recovery_pk), recovery_pk)?;
        for d in devices {
            v.push_device(rng, d)?;
        }
        v.sign_travel_list(owner, name, 1, recovery_slot)?;
        Ok(v)
    }

    /// Whether this vault is a travel collection (it has a travel list).
    pub fn is_travel_collection(&self) -> bool {
        self.setting(LIST_SETTING).is_some()
    }

    fn push_recipient_slot(
        &mut self,
        rng: &mut dyn SecureRandom,
        member: [u8; 32],
        kem_pk: &[u8],
    ) -> Result<SlotId, Error> {
        if self.slots.len() >= MAX_SLOTS {
            return Err(Error::TooManySlots);
        }
        let (ct, ss) = xwing::encapsulate(kem_pk, rng)?;
        let meta = KeyslotMeta {
            id: rng::array(rng)?,
            kdf: None,
            salt: rng::array(rng)?,
            factor: Factor::RecipientHybrid {
                member,
                encapsulated: ct,
            },
        };
        meta.validate()?;
        let kek = recipient_kek(&ss, &meta);
        let id = meta.id;
        let slot = wrap_slot(rng, &self.vault_id, &kek, meta, &self.vault_key)?;
        self.slots.push(slot);
        Ok(id)
    }

    fn push_device(&mut self, rng: &mut dyn SecureRandom, d: &TravelDevice) -> Result<(), Error> {
        d.public.check()?;
        self.push_recipient_slot(rng, d.public.fingerprint(), &d.public.kem)?;
        self.set_setting(&device_setting(d.device_id), Some(&d.public.to_bytes()))
    }

    fn sign_travel_list(
        &mut self,
        owner: &Identity,
        name: &str,
        epoch: u64,
        recovery_slot: SlotId,
    ) -> Result<(), Error> {
        let mut devices = Vec::new();
        for (n, raw) in self.settings_with_prefix(DEVICE_SETTING_PREFIX) {
            let id = device_id_of(n, DEVICE_SETTING_PREFIX).ok_or(Error::BadSetting)?;
            devices.push((DevicePublic::from_bytes(raw)?.fingerprint(), id));
        }
        let slots = self
            .slots
            .iter()
            .filter(|s| s.meta.id != recovery_slot)
            .filter_map(|s| match &s.meta.factor {
                Factor::RecipientHybrid { member, .. } => Some((s.meta.id, *member)),
                _ => None,
            })
            .collect();
        let signed = TravelList {
            vault_id: self.vault_id,
            key: self.key_fingerprint(&self.vault_key),
            epoch,
            name: name.to_owned(),
            owner: owner.public().fingerprint(),
            devices,
            slots,
            recovery_slot,
        };
        let signature = owner.sign_for(SignContext::TravelCollection, &format::encode(&signed))?;
        let value = format::encode(&StoredList { signed, signature });
        self.set_setting(LIST_SETTING, Some(&value))
    }

    fn travel_list(&self) -> Result<TravelList, Error> {
        let raw = self.setting(LIST_SETTING).ok_or(Error::NotFound)?;
        let st: StoredList =
            format::decode_canonical(raw).map_err(|_| Error::MembershipNotSigned)?;
        Ok(st.signed)
    }

    /// The verified travel collection, signed by `owner` (the person's own
    /// sharing identity, from the own vault). Fails with
    /// [`Error::MembershipNotSigned`] unless `owner` signed exactly this key,
    /// these device slots, these device keys and one recovery slot, and with
    /// [`Error::NotFound`] for a file that is not a travel collection
    /// (a family collection, say).
    pub fn travel_collection(&self, owner: &PublicIdentity) -> Result<TravelCollection, Error> {
        let bad = Error::MembershipNotSigned;
        if self.is_collection() {
            return Err(bad);
        }
        let raw = self.setting(LIST_SETTING).ok_or(Error::NotFound)?;
        let st: StoredList = format::decode_canonical(raw).map_err(|_| bad)?;
        let s = &st.signed;
        if !owner.verify_for(
            SignContext::TravelCollection,
            &format::encode(s),
            &st.signature,
        ) {
            return Err(bad);
        }
        if s.owner != owner.fingerprint()
            || s.vault_id != self.vault_id
            || s.key != self.key_fingerprint(&self.vault_key)
            || check_name(&s.name).is_err()
            || s.devices.len() > MAX_DEVICES
        {
            return Err(bad);
        }
        // Every header slot is a recipient slot: the signed device slots
        // plus exactly the recovery slot, nothing for an identity.
        let mut header = BTreeSet::new();
        let mut recovery = None;
        for sl in &self.slots {
            let Factor::RecipientHybrid { member, .. } = &sl.meta.factor else {
                return Err(bad);
            };
            if sl.meta.id == s.recovery_slot {
                recovery = Some(*member);
            } else {
                header.insert((sl.meta.id, *member));
            }
        }
        let recovery_fp = recovery.ok_or(bad)?;
        let signed: BTreeSet<(SlotId, [u8; 32])> = s.slots.iter().copied().collect();
        let listed: BTreeSet<[u8; 32]> = s.devices.iter().map(|d| d.0).collect();
        let ids: BTreeSet<u64> = s.devices.iter().map(|d| d.1).collect();
        if header != signed
            || signed.len() != s.slots.len()
            || listed.len() != s.devices.len()
            || ids.len() != s.devices.len()
            || signed.iter().map(|x| x.1).collect::<BTreeSet<_>>() != listed
            || listed.contains(&recovery_fp)
        {
            return Err(bad);
        }
        // The stored device keys are exactly the listed ones.
        let stored: Vec<(&str, &[u8])> = self.settings_with_prefix(DEVICE_SETTING_PREFIX).collect();
        if stored.len() != s.devices.len() {
            return Err(bad);
        }
        let mut devices = Vec::with_capacity(s.devices.len());
        for (fp, id) in &s.devices {
            let raw = self.setting(&device_setting(*id)).ok_or(bad)?;
            let public = DevicePublic::from_bytes(raw).map_err(|_| bad)?;
            if &public.fingerprint() != fp {
                return Err(bad);
            }
            devices.push(TravelDevice {
                device_id: *id,
                public,
            });
        }
        Ok(TravelCollection {
            name: s.name.clone(),
            owner: s.owner,
            epoch: s.epoch,
            devices,
            recovery_fp,
        })
    }

    /// Hide this collection from `device_id` (4.2 step 3): remove its slot
    /// and rotate the key, so neither the device's old key nor an old copy
    /// of the file opens what is written from now on. Every other device and
    /// the recovery slot (to `recovery_pk`, from the index) are wrapped to
    /// the new key. Run by whichever device does the hiding.
    pub fn hide_travel_device(
        &mut self,
        rng: &mut dyn SecureRandom,
        owner: &Identity,
        device_id: u64,
        recovery_pk: &[u8],
    ) -> Result<(), Error> {
        let c = self.travel_collection(&owner.public())?;
        if recovery_fp(recovery_pk) != c.recovery_fp {
            return Err(Error::FactorMismatch);
        }
        xwing::check_public_key(recovery_pk)?;
        if !c.devices.iter().any(|d| d.device_id == device_id) {
            return Err(Error::NotFound);
        }
        self.rotate_travel_key(rng, owner, &c, recovery_pk, Some(device_id))
    }

    /// Give `device` a slot wrapping the current key, without a rotation
    /// (4.3 step 3, 4.6). The caller has checked that it is an approved
    /// travel device, not hidden, and that its safety code matched.
    pub fn add_travel_device(
        &mut self,
        rng: &mut dyn SecureRandom,
        owner: &Identity,
        device: &TravelDevice,
    ) -> Result<(), Error> {
        let c = self.travel_collection(&owner.public())?;
        let fp = device.public.fingerprint();
        if c.devices
            .iter()
            .any(|d| d.device_id == device.device_id || d.public.fingerprint() == fp)
            || fp == c.recovery_fp
        {
            return Err(Error::AlreadyMember);
        }
        if c.devices.len() >= MAX_DEVICES {
            return Err(Error::TooManySlots);
        }
        let recovery_slot = self.travel_list()?.recovery_slot;
        self.push_device(rng, device)?;
        self.sign_travel_list(owner, &c.name, c.epoch + 1, recovery_slot)
    }

    fn rotate_travel_key(
        &mut self,
        rng: &mut dyn SecureRandom,
        owner: &Identity,
        c: &TravelCollection,
        recovery_pk: &[u8],
        drop: Option<u64>,
    ) -> Result<(), Error> {
        let new_key = Key::from_bytes(rng::array(rng)?);
        let items = self.rewrap_items(rng, &new_key)?;
        let old_slots: Vec<SlotId> = self.slots.iter().map(|s| s.meta.id).collect();
        self.retire_key();
        self.vault_key = new_key;
        self.items = items;
        self.slots.clear();
        let recovery_slot = self.push_recipient_slot(rng, c.recovery_fp, recovery_pk)?;
        for d in &c.devices {
            if Some(d.device_id) == drop {
                self.set_setting(&device_setting(d.device_id), None)?;
            } else {
                self.push_recipient_slot(rng, d.public.fingerprint(), &d.public.kem)?;
            }
        }
        self.note_removed(&old_slots);
        self.key_epoch = self.key_epoch.saturating_add(1);
        self.sign_travel_list(owner, &c.name, c.epoch + 1, recovery_slot)
    }
}

fn device_id_of(name: &str, prefix: &str) -> Option<u64> {
    let h = name.strip_prefix(prefix)?;
    (h.len() == 16 && h.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        .then(|| u64::from_str_radix(h, 16).ok())
        .flatten()
}

// ---------------------------------------------------------------------------
// Index in the own vault (3.2)

/// Where one travel collection lives. No name and no token.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TravelRef {
    /// The collection's vault id.
    pub id: [u8; 16],
    /// Mailbox server URL, without a token.
    pub server: String,
    /// Mailbox id, 32 lowercase hex.
    pub mailbox: String,
    /// The server's CA certificate (PEM) for an own server.
    pub ca_cert: Option<String>,
}

/// Setting `travel-collections` in the own vault.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TravelIndex {
    /// 1.
    pub version: u8,
    /// At most 16.
    pub collections: Vec<TravelRef>,
    /// The travel recovery key's X-Wing public key (1216 bytes).
    pub recovery_pk: Vec<u8>,
}

impl TravelIndex {
    /// A new, empty index for `recovery_pk`.
    pub fn new(recovery_pk: Vec<u8>) -> Result<TravelIndex, Error> {
        let i = TravelIndex {
            version: 1,
            collections: Vec::new(),
            recovery_pk,
        };
        i.check()?;
        Ok(i)
    }

    fn check(&self) -> Result<(), Error> {
        let ids: BTreeSet<_> = self.collections.iter().map(|c| c.id).collect();
        let ok = self.version == 1
            && self.collections.len() <= MAX_COLLECTIONS
            && ids.len() == self.collections.len()
            && self.collections.iter().all(|c| {
                !c.server.is_empty()
                    && c.server.len() <= MAX_TEXT
                    && c.mailbox.len() == 32
                    && c.mailbox
                        .bytes()
                        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                    && c.ca_cert.as_ref().is_none_or(|p| p.len() <= 4 * MAX_TEXT)
            });
        if !ok {
            return Err(Error::BadSetting);
        }
        xwing::check_public_key(&self.recovery_pk).map_err(|_| Error::BadSetting)
    }

    /// The setting's value.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        self.check()?;
        Ok(format::encode(self))
    }

    /// Decode and check the setting's value.
    pub fn decode(value: &[u8]) -> Result<TravelIndex, Error> {
        let i: TravelIndex = format::decode_canonical(value)?;
        i.check()?;
        Ok(i)
    }

    /// Add a collection (at most 16, ids unique).
    pub fn add(&mut self, r: TravelRef) -> Result<(), Error> {
        self.collections.push(r);
        if let Err(e) = self.check() {
            self.collections.pop();
            return Err(e);
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------
// Signed records in the own vault (3.2)

#[derive(Serialize, Deserialize)]
struct SignedRecord {
    record: Vec<u8>,
    sig: Vec<u8>,
}

fn sign_record<T: Serialize>(
    key: &DeviceKey,
    context: SignContext,
    record: &T,
) -> Result<Vec<u8>, Error> {
    let record = format::encode(record);
    let sig = key.sign_for(context, &record)?;
    Ok(format::encode(&SignedRecord { record, sig }))
}

/// Decode a record, check it is filed under its own device's name, and
/// verify it with the key that `signer` names (looked up with `key_of`).
fn open_record<T: Serialize + for<'de> Deserialize<'de>>(
    name: &str,
    prefix: &str,
    value: &[u8],
    context: SignContext,
    device_of: impl Fn(&T) -> (u8, u64, u64),
    key_of: &dyn Fn(u64) -> Option<DevicePublic>,
) -> Result<T, Error> {
    let s: SignedRecord = format::decode_canonical(value)?;
    let r: T = format::decode_canonical(&s.record)?;
    let (version, device_id, signer) = device_of(&r);
    if version != 1 || device_id_of(name, prefix) != Some(device_id) {
        return Err(Error::Malformed);
    }
    let key = key_of(signer).ok_or(Error::BadSignature)?;
    if !key.verify_for(context, &s.record, &s.sig) {
        return Err(Error::BadSignature);
    }
    Ok(r)
}

/// Setting `travel-approval/<id>`: `device_fp` of `device_id` is a travel
/// device, approved by `approved_by` after a safety-code check (4.6).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TravelApproval {
    /// 1.
    pub version: u8,
    /// The approved device.
    pub device_id: u64,
    /// The device key approved; a new key needs a new approval.
    pub device_fp: [u8; 32],
    /// The approving device; equal to `device_id` only for the first one.
    pub approved_by: u64,
    /// When, seconds since the Unix epoch.
    pub at: u64,
}

impl TravelApproval {
    /// Sign with the approver's device key; the setting's value.
    pub fn sign(&self, approver: &DeviceKey) -> Result<Vec<u8>, Error> {
        sign_record(approver, SignContext::TravelApproval, self)
    }

    /// Decode setting `name` and verify it with the approver's key from
    /// `key_of` (the registry).
    pub fn open(
        name: &str,
        value: &[u8],
        key_of: &dyn Fn(u64) -> Option<DevicePublic>,
    ) -> Result<TravelApproval, Error> {
        open_record(
            name,
            APPROVAL_PREFIX,
            value,
            SignContext::TravelApproval,
            |r: &TravelApproval| (r.version, r.device_id, r.approved_by),
            key_of,
        )
    }

    /// Whether this approval covers `key`: an approval for an old device
    /// key never covers a new one.
    pub fn covers(&self, key: &DevicePublic) -> bool {
        self.device_fp == key.fingerprint()
    }
}

/// Setting `travel/<id>`: collections hidden on `device_id`, written by the
/// device itself or by another device on its behalf (4.2 step 4).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TravelState {
    /// 1.
    pub version: u8,
    /// The hidden device.
    pub device_id: u64,
    /// +1 on every change.
    pub epoch: u64,
    /// Collection ids hidden on the device.
    pub hidden: Vec<[u8; 16]>,
    /// When travel mode was turned on.
    pub since: u64,
    /// The device that turned it on (and signed this).
    pub by: u64,
    /// The hidden device's key epoch after its rotation.
    pub device_key_epoch: u64,
}

impl TravelState {
    /// Sign with the device key of `by`; the setting's value.
    pub fn sign(&self, signer: &DeviceKey) -> Result<Vec<u8>, Error> {
        if self.hidden.len() > MAX_COLLECTIONS {
            return Err(Error::BadSetting);
        }
        sign_record(signer, SignContext::Travel, self)
    }

    /// Decode setting `name` and verify it with the key of `by`.
    pub fn open(
        name: &str,
        value: &[u8],
        key_of: &dyn Fn(u64) -> Option<DevicePublic>,
    ) -> Result<TravelState, Error> {
        let s: TravelState = open_record(
            name,
            STATE_PREFIX,
            value,
            SignContext::Travel,
            |r: &TravelState| (r.version, r.device_id, r.by),
            key_of,
        )?;
        if s.hidden.len() > MAX_COLLECTIONS {
            return Err(Error::Malformed);
        }
        Ok(s)
    }
}

/// Setting `travel-restore/<id>`: another travel device `by` ended the
/// hiding of `device_id` up to `clears_epoch`, for the device key it checked
/// by safety code (4.3 step 5).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TravelRestoreRecord {
    /// 1.
    pub version: u8,
    /// The restored device.
    pub device_id: u64,
    /// The [`TravelState`] epoch this ends.
    pub clears_epoch: u64,
    /// The restored device's key, as checked by safety code.
    pub device_fp: [u8; 32],
    /// The restoring device; never `device_id`.
    pub by: u64,
    /// When, seconds since the Unix epoch.
    pub at: u64,
}

impl TravelRestoreRecord {
    /// Sign with the restoring device's key; the setting's value. A device
    /// cannot restore itself.
    pub fn sign(&self, signer: &DeviceKey) -> Result<Vec<u8>, Error> {
        if self.by == self.device_id {
            return Err(Error::NotOwner);
        }
        sign_record(signer, SignContext::TravelRestore, self)
    }

    /// Decode setting `name` and verify it with the key of `by`.
    pub fn open(
        name: &str,
        value: &[u8],
        key_of: &dyn Fn(u64) -> Option<DevicePublic>,
    ) -> Result<TravelRestoreRecord, Error> {
        open_record(
            name,
            RESTORE_PREFIX,
            value,
            SignContext::TravelRestore,
            |r: &TravelRestoreRecord| (r.version, r.device_id, r.by),
            key_of,
        )
    }
}

/// Whether a device is in travel mode, by the rule of 3.2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TravelStatus {
    /// Travel mode is on: a hiding record exists that no valid restore
    /// cleared. Such a device is not a travel device and gets no slot.
    pub on: bool,
    /// The collection ids its newest hiding record names.
    pub hidden: Vec<[u8; 16]>,
}

/// The rule of 3.2, the same on every device. `state` and `restore` are the
/// device's verified records; `current_fp` is its device key now (from the
/// registry); `may_restore(b)` says whether `b` is a travel device that is
/// not itself hidden. The device is in travel mode unless a restore record
/// for it, signed by a **different** such device, clears at least the
/// state's epoch for the key it has now. A hiding record with fewer ids, or
/// none, written later does not end travel mode: only a restore does.
pub fn status(
    device_id: u64,
    state: Option<&TravelState>,
    restore: Option<&TravelRestoreRecord>,
    current_fp: Option<&[u8; 32]>,
    may_restore: &dyn Fn(u64) -> bool,
) -> TravelStatus {
    let Some(st) = state.filter(|s| s.device_id == device_id) else {
        return TravelStatus {
            on: false,
            hidden: Vec::new(),
        };
    };
    let cleared = restore.is_some_and(|r| {
        r.device_id == device_id
            && r.by != device_id
            && r.clears_epoch >= st.epoch
            && current_fp == Some(&r.device_fp)
            && may_restore(r.by)
    });
    TravelStatus {
        on: !cleared,
        hidden: if cleared {
            Vec::new()
        } else {
            st.hidden.clone()
        },
    }
}

// ---------------------------------------------------------------------------
// Restore message (3.5)

/// The body of a travel restore signal (kind 2), sealed to the restored
/// device's new key.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct TravelRestore {
    /// 1.
    pub version: u8,
    /// The restored device.
    pub device_id: u64,
    /// The key the box is sealed to.
    pub device_fp: [u8; 32],
    /// (collection id, join ticket), at most 16.
    pub collections: Vec<([u8; 16], String)>,
}

impl TravelRestore {
    fn check(&self) -> Result<(), Error> {
        let ids: BTreeSet<_> = self.collections.iter().map(|c| c.0).collect();
        if self.version != 1
            || self.collections.len() > MAX_COLLECTIONS
            || ids.len() != self.collections.len()
            || self.collections.iter().any(|c| c.1.len() > MAX_TEXT)
        {
            return Err(Error::Malformed);
        }
        Ok(())
    }

    /// Seal to `to` (the device's key from the registry, checked by safety
    /// code). `aad` is the signal header it travels in.
    pub fn seal(
        &self,
        rng: &mut dyn SecureRandom,
        to: &DevicePublic,
        aad: &[u8],
    ) -> Result<Vec<u8>, Error> {
        self.check()?;
        if to.fingerprint() != self.device_fp {
            return Err(Error::FactorMismatch);
        }
        let id = self.device_id.to_le_bytes();
        let ids: [&[u8]; 1] = [&id];
        let bind = xbox::Bind {
            recipient_fp: self.device_fp,
            ids: &ids,
        };
        let body = format::encode_secret(self);
        xbox::seal(
            rng,
            &to.kem,
            xbox::Purpose::TravelRestore,
            &bind,
            aad,
            &body,
            None,
        )
    }

    /// Open a restore box with this device's key. Only the key it was
    /// sealed to opens it, and the body must name this device and key.
    pub fn open(
        key: &DeviceKey,
        device_id: u64,
        aad: &[u8],
        boxed: &[u8],
    ) -> Result<TravelRestore, Error> {
        let fp = key.public().fingerprint();
        let id = device_id.to_le_bytes();
        let ids: [&[u8]; 1] = [&id];
        let bind = xbox::Bind {
            recipient_fp: fp,
            ids: &ids,
        };
        let pt = key.open_box(xbox::Purpose::TravelRestore, &bind, aad, boxed, None)?;
        let r: TravelRestore = format::decode_canonical(&pt)?;
        r.check()?;
        if r.device_id != device_id || r.device_fp != fp {
            return Err(Error::Malformed);
        }
        Ok(r)
    }
}

#[cfg(test)]
mod tests;
