//! Unlocking, editing and writing a vault (sections 4 to 6).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use unicode_normalization::UnicodeNormalization;
use vault_secmem::SecretVec;
use zeroize::Zeroizing;

use crate::Error;
use crate::clock::{Clock, DeviceId};
use crate::crypto::{self, NONCE_LEN, OpenError, TAG_LEN};
use crate::format::{
    self, AEAD_XCHACHA20POLY1305, Argon2Params, FORMAT_VERSION, Factor, Header, KdfCost, Keyslot,
    KeyslotMeta, MAX_HEADER_LEN, MAX_SLOTS, ParsedVault, SealedBody, SlotId, arr48,
};
use crate::identity::Identity;
use crate::recovery::RecoveryCode;
use crate::rng::{self, SecureRandom};
use crate::secret::{HwKey, Key};

/// Random 16-byte item identifier.
pub type ItemId = [u8; 16];

/// A credential for one keyslot.
pub enum Unlock<'a> {
    /// For daily-use slots. `hw_key` must be `Some` exactly for FIDO2 and TPM slots.
    Password {
        /// The password as typed. It is normalized to NFC (section 4.1).
        password: &'a str,
        /// The hardware factor's secret, if the slot has one.
        hw_key: Option<&'a HwKey>,
    },
    /// For the recovery slot: the recovery code as typed.
    Recovery {
        /// Recovery code, with or without hyphens.
        code: &'a str,
    },
    /// For a member slot of a shared collection: the member's own sharing
    /// identity, from their personal vault.
    Member {
        /// The member's identity.
        identity: &'a Identity,
    },
}

/// The body as first written, before sync (section 5).
#[derive(Serialize, Deserialize)]
struct BodyV1 {
    generation: u64,
    slot_labels: Vec<(SlotId, String)>,
    items: Vec<ItemRecord>,
}

/// The body with merge metadata (section 5.1), before retired keys.
#[derive(Serialize, Deserialize)]
struct BodyV2 {
    generation: u64,
    slot_labels: Vec<(SlotId, String)>,
    items: Vec<ItemRecord>,
    clocks: Vec<(ItemId, Clock)>,
    tombstones: Vec<(ItemId, Clock)>,
    removed_slots: Vec<SlotId>,
    key_epoch: u64,
}

/// The body with retired vault keys (section 5.1), before settings.
#[derive(Serialize, Deserialize)]
pub(crate) struct BodyV3 {
    generation: u64,
    slot_labels: Vec<(SlotId, String)>,
    items: Vec<ItemRecord>,
    clocks: Vec<(ItemId, Clock)>,
    tombstones: Vec<(ItemId, Clock)>,
    removed_slots: Vec<SlotId>,
    key_epoch: u64,
    retired_keys: Vec<[u8; 32]>,
}

/// The body with vault settings (section 5.2). Readers try this first and
/// fall back to [`BodyV3`], [`BodyV2`] and [`BodyV1`].
#[derive(Serialize, Deserialize)]
struct Body {
    generation: u64,
    slot_labels: Vec<(SlotId, String)>,
    items: Vec<ItemRecord>,
    clocks: Vec<(ItemId, Clock)>,
    tombstones: Vec<(ItemId, Clock)>,
    removed_slots: Vec<SlotId>,
    key_epoch: u64,
    retired_keys: Vec<[u8; 32]>,
    settings: Vec<Setting>,
}

/// A named vault-wide setting, such as the cloud sync server (section 5.2).
/// The value is opaque to this crate. An empty value means "removed" and is
/// kept, so an older copy cannot bring the setting back.
#[derive(Serialize, Deserialize, Clone)]
pub(crate) struct Setting {
    pub(crate) name: String,
    /// +1 on every change of this setting.
    pub(crate) stamp: u64,
    /// The device that made this change; breaks ties between equal stamps.
    pub(crate) device: DeviceId,
    pub(crate) value: Zeroizing<Vec<u8>>,
}

impl Setting {
    /// Merge order: the higher stamp, then device, then value wins.
    pub(crate) fn rank(&self) -> (u64, DeviceId, &[u8]) {
        (self.stamp, self.device, &self.value)
    }
}

/// Longest setting name and value accepted.
pub const MAX_SETTING_NAME: usize = 64;
/// Largest setting value accepted.
pub const MAX_SETTING_VALUE: usize = 16 * 1024;

#[derive(Serialize, Deserialize, Clone)]
pub(crate) struct ItemRecord {
    pub(crate) item_id: ItemId,
    pub(crate) version: u64,
    pub(crate) key_nonce: [u8; NONCE_LEN],
    pub(crate) key_commit: [u8; 32],
    #[serde(with = "arr48")]
    pub(crate) wrapped_item_key: [u8; 48],
    pub(crate) data_nonce: [u8; NONCE_LEN],
    pub(crate) data_commit: [u8; 32],
    pub(crate) data_ciphertext: Vec<u8>,
}

/// An unlocked vault. Holds the vault key in memory until dropped.
pub struct Vault {
    pub(crate) vault_id: [u8; 16],
    pub(crate) vault_key: Key,
    pub(crate) slots: Vec<Keyslot>,
    pub(crate) generation: u64,
    pub(crate) slot_labels: Vec<(SlotId, String)>,
    pub(crate) items: Vec<ItemRecord>,
    /// Per-item version vectors; an item with no entry has the empty clock.
    pub(crate) clocks: BTreeMap<ItemId, Clock>,
    /// Deleted items and the clock they were deleted at.
    pub(crate) tombstones: BTreeMap<ItemId, Clock>,
    /// Every slot ever removed, so a merge never brings one back.
    pub(crate) removed_slots: Vec<SlotId>,
    /// +1 on every revoke; on a merge of two different vault keys, the
    /// higher epoch wins.
    pub(crate) key_epoch: u64,
    /// Fingerprints of every vault key this vault has moved on from (a
    /// revoke, or taking a newer key in a merge), sorted. A copy under one of
    /// these keys is old and is never merged, whatever epoch it claims.
    pub(crate) retired_keys: Vec<[u8; 32]>,
    /// Vault-wide settings by name (section 5.2), including removed ones.
    pub(crate) settings: BTreeMap<String, Setting>,
    /// Who is editing, for the clocks. Not stored in the file.
    pub(crate) device: DeviceId,
}

fn slot_aad(vault_id: &[u8; 16], meta: &KeyslotMeta) -> Vec<u8> {
    let mut aad = Vec::new();
    aad.extend_from_slice(b"vault/slot-aad/v1");
    aad.extend_from_slice(vault_id);
    aad.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
    aad.extend_from_slice(&format::encode(meta));
    aad
}

pub(crate) fn item_key_aad(vault_id: &[u8; 16], item_id: &ItemId) -> Vec<u8> {
    [b"vault/item-key/v1".as_slice(), vault_id, item_id].concat()
}

pub(crate) fn item_data_aad(vault_id: &[u8; 16], item_id: &ItemId, version: u64) -> Vec<u8> {
    [
        b"vault/item-data/v1".as_slice(),
        vault_id,
        item_id,
        &version.to_le_bytes(),
        &FORMAT_VERSION.to_le_bytes(),
    ]
    .concat()
}

pub(crate) fn header_key(vault_key: &Key, vault_id: &[u8; 16]) -> Key {
    crypto::hkdf(
        vault_key.as_bytes(),
        Some(vault_id),
        &[b"vault/header-mac/v1"],
    )
}

pub(crate) fn body_key(vault_key: &Key, vault_id: &[u8; 16]) -> Key {
    crypto::hkdf(vault_key.as_bytes(), Some(vault_id), &[b"vault/body/v1"])
}

pub(crate) fn body_aad(vault_id: &[u8; 16], header_mac: &[u8; 32]) -> Vec<u8> {
    [
        b"vault/body-aad/v1".as_slice(),
        vault_id,
        &FORMAT_VERSION.to_le_bytes(),
        header_mac,
    ]
    .concat()
}

/// Padded plaintext size: next 4 KiB up to 64 KiB, then next 64 KiB (section 5).
fn padded_len(len: usize) -> usize {
    let bucket = if len <= 64 * 1024 { 4096 } else { 64 * 1024 };
    len.div_ceil(bucket).max(1) * bucket
}

/// Derive a slot's KEK (section 4.3).
fn derive_kek(meta: &KeyslotMeta, cred: &Unlock<'_>) -> Result<Key, Error> {
    match (cred, &meta.factor) {
        (Unlock::Password { password, hw_key }, f) if f.is_daily_use() => {
            if f.needs_hw_key() != hw_key.is_some() {
                return Err(Error::FactorMismatch);
            }
            let kdf = meta.kdf.as_ref().ok_or(Error::Malformed)?;
            let normalized = Zeroizing::new(password.nfc().collect::<String>());
            let pw_key = crypto::argon2id(normalized.as_bytes(), kdf)?;
            let mut ikm = Zeroizing::new([0u8; 64]);
            ikm[..32].copy_from_slice(pw_key.as_bytes());
            if let Some(hw) = hw_key {
                ikm[32..].copy_from_slice(hw.as_bytes());
            }
            Ok(crypto::hkdf(
                ikm.as_ref(),
                Some(&meta.salt),
                &[b"vault/kek/v1", &meta.id],
            ))
        }
        (Unlock::Recovery { code }, Factor::Recovery) => {
            let secret = RecoveryCode::decode(code)?;
            Ok(recovery_kek(&secret, meta))
        }
        (
            Unlock::Member { identity },
            Factor::RecipientHybrid {
                member,
                encapsulated,
            },
        ) => {
            if identity.public().fingerprint() != *member {
                return Err(Error::FactorMismatch);
            }
            let ss = identity.kem().decapsulate(encapsulated)?;
            Ok(recipient_kek(&ss, meta))
        }
        _ => Err(Error::FactorMismatch),
    }
}

fn recovery_kek(secret: &Key, meta: &KeyslotMeta) -> Key {
    crypto::hkdf(
        secret.as_bytes(),
        Some(&meta.salt),
        &[b"vault/kek-recovery/v1", &meta.id],
    )
}

pub(crate) fn recipient_kek(ss: &[u8; 32], meta: &KeyslotMeta) -> Key {
    let member = match &meta.factor {
        Factor::RecipientHybrid { member, .. } => member.as_slice(),
        _ => &[],
    };
    crypto::hkdf(
        ss,
        Some(&meta.salt),
        &[b"vault/kek-recipient/v1", &meta.id, member],
    )
}

pub(crate) fn wrap_slot(
    rng: &mut dyn SecureRandom,
    vault_id: &[u8; 16],
    kek: &Key,
    meta: KeyslotMeta,
    vault_key: &Key,
) -> Result<Keyslot, Error> {
    let sealed = crypto::seal(rng, kek, &slot_aad(vault_id, &meta), vault_key.as_bytes())?;
    Ok(Keyslot {
        meta,
        nonce: sealed.nonce,
        commit: sealed.commit,
        wrapped_vault_key: sealed.ciphertext.try_into().map_err(|_| Error::Malformed)?,
    })
}

pub(crate) fn unwrap_slot(vault_id: &[u8; 16], kek: &Key, slot: &Keyslot) -> Result<Key, Error> {
    let aad = slot_aad(vault_id, &slot.meta);
    let pt = crypto::open(
        kek,
        &slot.nonce,
        &slot.commit,
        &slot.wrapped_vault_key,
        &aad,
    )
    .map_err(|e| match e {
        OpenError::WrongKey => Error::WrongFactor,
        OpenError::Corrupt => Error::CorruptSlot,
    })?;
    to_key(&pt).ok_or(Error::CorruptSlot)
}

/// The vault key of a locked vault, wrapped under a random key that lives
/// only in `vaultd`'s memory, so that the vault can be opened again without
/// a factor (quick unlock, format.md section 4.6). `vaultd` never writes it
/// to disk; the phone apps store it, with the wrap key in the platform
/// keystore behind a biometric check.
pub struct ParkedKey {
    vault_id: [u8; 16],
    sealed: crypto::Sealed,
}

/// Tag and length of an encoded [`ParkedKey`]: tag, vault ID, nonce, key
/// commitment, then the sealed 32-byte vault key with its tag.
const PARKED_TAG: &[u8; 8] = b"VPARK\x00\x00\x01";
const PARKED_LEN: usize = 8 + 16 + NONCE_LEN + 32 + 32 + TAG_LEN;

impl ParkedKey {
    /// Encode for a phone app that keeps the parked key in its own storage
    /// across restarts (format.md section 4.6). The bytes are useless without
    /// the wrap key, which the app keeps in the platform keystore.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PARKED_LEN);
        out.extend_from_slice(PARKED_TAG);
        out.extend_from_slice(&self.vault_id);
        out.extend_from_slice(&self.sealed.nonce);
        out.extend_from_slice(&self.sealed.commit);
        out.extend_from_slice(&self.sealed.ciphertext);
        out
    }

    /// Decode [`ParkedKey::to_bytes`].
    pub fn from_bytes(bytes: &[u8]) -> Result<ParkedKey, Error> {
        if bytes.len() != PARKED_LEN || !bytes.starts_with(PARKED_TAG) {
            return Err(Error::Malformed);
        }
        let rest = &bytes[PARKED_TAG.len()..];
        let (vault_id, rest) = rest.split_at(16);
        let (nonce, rest) = rest.split_at(NONCE_LEN);
        let (commit, ciphertext) = rest.split_at(32);
        fn arr<const N: usize>(b: &[u8]) -> Result<[u8; N], Error> {
            b.try_into().map_err(|_| Error::Malformed)
        }
        Ok(ParkedKey {
            vault_id: arr(vault_id)?,
            sealed: crypto::Sealed {
                nonce: arr(nonce)?,
                commit: arr(commit)?,
                ciphertext: ciphertext.to_vec(),
            },
        })
    }

    /// The vault this key opens.
    pub fn vault_id(&self) -> [u8; 16] {
        self.vault_id
    }
}

fn parked_aad(vault_id: &[u8; 16]) -> Vec<u8> {
    [b"vault/parked-key/v1".as_slice(), vault_id].concat()
}

pub(crate) fn to_key(bytes: &[u8]) -> Option<Key> {
    let arr: [u8; 32] = bytes.try_into().ok()?;
    Some(Key::from_bytes(arr))
}

impl ParsedVault {
    /// Unlock with one slot's credential, then verify the header MAC and
    /// decrypt the body (sections 4.4, 4.5 and 5).
    pub fn unlock(&self, slot_id: &SlotId, cred: &Unlock<'_>) -> Result<Vault, Error> {
        let vault_id = self.header.vault_id;
        let slot = self
            .header
            .slots
            .iter()
            .find(|s| &s.meta.id == slot_id)
            .ok_or(Error::NotFound)?;
        if !slot.meta.factor.is_supported() {
            return Err(Error::FactorMismatch);
        }
        let kek = derive_kek(&slot.meta, cred)?;
        let vault_key = unwrap_slot(&vault_id, &kek, slot)?;
        self.open_body(vault_key)
    }

    /// Open the `RecipientHybrid` slot whose member is `fp` with the X-Wing
    /// secret behind it (travel collections: a device key or the travel
    /// recovery key). Fails with [`Error::NotFound`] if there is no such slot.
    pub(crate) fn unlock_recipient(
        &self,
        fp: &[u8; 32],
        kem: &crate::xwing::XWingSecret,
    ) -> Result<Vault, Error> {
        let slot = self
            .header
            .slots
            .iter()
            .find(|s| matches!(&s.meta.factor, Factor::RecipientHybrid { member, .. } if member == fp))
            .ok_or(Error::NotFound)?;
        let Factor::RecipientHybrid { encapsulated, .. } = &slot.meta.factor else {
            return Err(Error::NotFound);
        };
        let ss = kem.decapsulate(encapsulated)?;
        let kek = recipient_kek(&ss, &slot.meta);
        let vault_key = unwrap_slot(&self.header.vault_id, &kek, slot)?;
        self.open_body(vault_key)
    }

    /// Open another copy of an unlocked vault with the key it already holds,
    /// as when merging a synced copy. Fails with [`Error::DifferentVault`]
    /// for another vault, and [`Error::DifferentKey`] when this copy's header
    /// does not verify under that key: its key was rotated on another
    /// device, or the file was tampered with.
    pub fn open_with(&self, vault: &Vault) -> Result<Vault, Error> {
        if self.header.vault_id != vault.vault_id {
            return Err(Error::DifferentVault);
        }
        match self.open_body(vault.vault_key.copy()) {
            Err(Error::HeaderTampered) => Err(Error::DifferentKey),
            r => r.map(|mut v| {
                v.device = vault.device;
                v
            }),
        }
    }

    /// Open the vault again with a key from [`Vault::park`] and the wrap key
    /// it was parked under (quick unlock). Like [`ParsedVault::open_with`],
    /// fails with [`Error::DifferentKey`] if the key was rotated meanwhile.
    pub fn resume(&self, parked: &ParkedKey, wrap: &HwKey) -> Result<Vault, Error> {
        if self.header.vault_id != parked.vault_id {
            return Err(Error::DifferentVault);
        }
        let key = Key::from_bytes(*wrap.as_bytes());
        let pt = crypto::open(
            &key,
            &parked.sealed.nonce,
            &parked.sealed.commit,
            &parked.sealed.ciphertext,
            &parked_aad(&parked.vault_id),
        )
        .map_err(|_| Error::WrongFactor)?;
        let vault_key = to_key(&pt).ok_or(Error::WrongFactor)?;
        match self.open_body(vault_key) {
            Err(Error::HeaderTampered) => Err(Error::DifferentKey),
            r => r,
        }
    }

    fn open_body(&self, vault_key: Key) -> Result<Vault, Error> {
        let vault_id = self.header.vault_id;
        if !crypto::hmac_verify(
            &header_key(&vault_key, &vault_id),
            &[&self.mac_input],
            &self.header_mac,
        ) {
            return Err(Error::HeaderTampered);
        }

        let plain = crypto::open(
            &body_key(&vault_key, &vault_id),
            &self.body.nonce,
            &self.body.commit,
            &self.body.ciphertext,
            &body_aad(&vault_id, &self.header_mac),
        )
        .map_err(|_| Error::CorruptBody)?;
        if plain.len() < 8 {
            return Err(Error::CorruptBody);
        }
        let len = u64::from_le_bytes(plain[..8].try_into().unwrap());
        let rest = &plain[8..];
        let len = usize::try_from(len)
            .ok()
            .filter(|&l| l <= rest.len())
            .ok_or(Error::CorruptBody)?;
        if rest[len..].iter().any(|&b| b != 0) || plain.len() != padded_len(8 + len) {
            return Err(Error::CorruptBody);
        }
        let body = decode_body(&rest[..len])?;
        let mut clocks = BTreeMap::new();
        for (id, c) in body.clocks {
            if body.items.iter().any(|r| r.item_id == id) {
                clocks.insert(id, c.normalized());
            }
        }
        let mut removed_slots = body.removed_slots;
        removed_slots.sort_unstable();
        removed_slots.dedup();
        let mut retired_keys = body.retired_keys;
        retired_keys.sort_unstable();
        retired_keys.dedup();
        let mut settings: BTreeMap<String, Setting> = BTreeMap::new();
        for st in body.settings {
            if st.name.is_empty()
                || st.name.len() > MAX_SETTING_NAME
                || st.value.len() > MAX_SETTING_VALUE
            {
                return Err(Error::CorruptBody);
            }
            match settings.get(&st.name) {
                Some(have) if have.rank() >= st.rank() => {}
                _ => {
                    settings.insert(st.name.clone(), st);
                }
            }
        }

        Ok(Vault {
            vault_id,
            vault_key,
            slots: self.header.slots.clone(),
            generation: body.generation,
            slot_labels: body.slot_labels,
            items: body.items,
            clocks,
            tombstones: body
                .tombstones
                .into_iter()
                .map(|(id, c)| (id, c.normalized()))
                .collect(),
            removed_slots,
            key_epoch: body.key_epoch,
            retired_keys,
            settings,
            device: 0,
        })
    }
}

fn decode_body(bytes: &[u8]) -> Result<Body, Error> {
    if let Ok(b) = format::decode_canonical::<Body>(bytes) {
        return Ok(b);
    }
    if let Ok(b) = format::decode_canonical::<BodyV3>(bytes) {
        return Ok(Body {
            generation: b.generation,
            slot_labels: b.slot_labels,
            items: b.items,
            clocks: b.clocks,
            tombstones: b.tombstones,
            removed_slots: b.removed_slots,
            key_epoch: b.key_epoch,
            retired_keys: b.retired_keys,
            settings: Vec::new(),
        });
    }
    if let Ok(b) = format::decode_canonical::<BodyV2>(bytes) {
        return Ok(Body {
            generation: b.generation,
            slot_labels: b.slot_labels,
            items: b.items,
            clocks: b.clocks,
            tombstones: b.tombstones,
            removed_slots: b.removed_slots,
            key_epoch: b.key_epoch,
            retired_keys: Vec::new(),
            settings: Vec::new(),
        });
    }
    let v1: BodyV1 = format::decode_canonical(bytes).map_err(|_| Error::CorruptBody)?;
    Ok(Body {
        generation: v1.generation,
        slot_labels: v1.slot_labels,
        items: v1.items,
        clocks: Vec::new(),
        tombstones: Vec::new(),
        removed_slots: Vec::new(),
        key_epoch: 0,
        retired_keys: Vec::new(),
        settings: Vec::new(),
    })
}

impl Vault {
    /// A new, empty vault with a fresh vault ID and vault key. Add a daily-use
    /// slot and a backup slot before writing it (section 6.1).
    pub fn new(rng: &mut dyn SecureRandom) -> Result<Vault, Error> {
        Ok(Vault {
            vault_id: rng::array(rng)?,
            vault_key: Key::from_bytes(rng::array(rng)?),
            slots: Vec::new(),
            generation: 0,
            slot_labels: Vec::new(),
            items: Vec::new(),
            clocks: BTreeMap::new(),
            tombstones: BTreeMap::new(),
            removed_slots: Vec::new(),
            key_epoch: 0,
            retired_keys: Vec::new(),
            settings: BTreeMap::new(),
            device: 0,
        })
    }

    /// Wrap this vault's key under `wrap`, for [`ParsedVault::resume`].
    pub fn park(&self, wrap: &HwKey, rng: &mut dyn SecureRandom) -> Result<ParkedKey, Error> {
        let key = Key::from_bytes(*wrap.as_bytes());
        let sealed = crypto::seal(
            rng,
            &key,
            &parked_aad(&self.vault_id),
            self.vault_key.as_bytes(),
        )?;
        Ok(ParkedKey {
            vault_id: self.vault_id,
            sealed,
        })
    }

    /// Set who is editing. Every edit is counted against this device in the
    /// item's clock, so copies edited on different devices can be merged.
    pub fn set_device(&mut self, device: DeviceId) {
        self.device = device;
    }

    /// The vault's permanent identifier.
    pub fn vault_id(&self) -> [u8; 16] {
        self.vault_id
    }

    /// The body's plaintext encoding (section 5).
    pub(crate) fn encode_body(&self) -> SecretVec {
        let body = Body {
            generation: self.generation,
            slot_labels: self.slot_labels.clone(),
            items: self.items.clone(),
            clocks: self
                .items
                .iter()
                .filter_map(|r| Some((r.item_id, self.clocks.get(&r.item_id)?.clone())))
                .collect(),
            tombstones: self
                .tombstones
                .iter()
                .map(|(id, c)| (*id, c.clone()))
                .collect(),
            removed_slots: self.removed_slots.clone(),
            key_epoch: self.key_epoch,
            retired_keys: self.retired_keys.clone(),
            settings: self.settings.values().cloned().collect(),
        };
        // Without settings, write the older body (v3), which earlier program
        // versions still open; the settings field is added only when used.
        if body.settings.is_empty() {
            format::encode_secret(&BodyV3 {
                generation: body.generation,
                slot_labels: body.slot_labels,
                items: body.items,
                clocks: body.clocks,
                tombstones: body.tombstones,
                removed_slots: body.removed_slots,
                key_epoch: body.key_epoch,
                retired_keys: body.retired_keys,
            })
        } else {
            format::encode_secret(&body)
        }
    }

    /// A vault-wide setting's value (section 5.2), if it is set.
    pub fn setting(&self, name: &str) -> Option<&[u8]> {
        self.settings
            .get(name)
            .map(|s| s.value.as_slice())
            .filter(|v| !v.is_empty())
    }

    /// Every set (not removed) setting whose name starts with `prefix`,
    /// sorted by name.
    pub fn settings_with_prefix<'a>(
        &'a self,
        prefix: &'a str,
    ) -> impl Iterator<Item = (&'a str, &'a [u8])> + 'a {
        self.settings
            .range(prefix.to_owned()..)
            .take_while(move |(n, _)| n.starts_with(prefix))
            .filter(|(_, s)| !s.value.is_empty())
            .map(|(n, s)| (n.as_str(), s.value.as_slice()))
    }

    /// Set a vault-wide setting, or remove it with `None`. Merged like an
    /// item: the latest change wins on every device (section 5.2).
    pub fn set_setting(&mut self, name: &str, value: Option<&[u8]>) -> Result<(), Error> {
        let value = value.unwrap_or_default();
        if name.is_empty() || name.len() > MAX_SETTING_NAME || value.len() > MAX_SETTING_VALUE {
            return Err(Error::BadSetting);
        }
        let stamp = self
            .settings
            .get(name)
            .map_or(0, |s| s.stamp)
            .saturating_add(1);
        self.settings.insert(
            name.to_owned(),
            Setting {
                name: name.to_owned(),
                stamp,
                device: self.device,
                value: Zeroizing::new(value.to_vec()),
            },
        );
        Ok(())
    }

    /// Write counter, for rollback detection by the caller (section 6.6).
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// The vault key's epoch: +1 on every revoke, and taken from the other
    /// copy when a merge takes its newer key. A caller that sealed something
    /// under the vault key (a device key file) re-seals it when this changes.
    pub fn key_epoch(&self) -> u64 {
        self.key_epoch
    }

    /// Public metadata of every keyslot.
    pub fn slots(&self) -> impl Iterator<Item = &KeyslotMeta> {
        self.slots.iter().map(|s| &s.meta)
    }

    /// The label stored for a slot, if any.
    pub fn slot_label(&self, id: &SlotId) -> Option<&str> {
        self.slot_labels
            .iter()
            .find(|(i, _)| i == id)
            .map(|(_, l)| l.as_str())
    }

    fn check_room(&self) -> Result<(), Error> {
        if self.slots.len() >= MAX_SLOTS {
            Err(Error::TooManySlots)
        } else {
            Ok(())
        }
    }

    /// Enroll a daily-use slot (section 6.2). For FIDO2 the caller generates
    /// `prf_input`, runs hmac-secret with the matching UV mode, and passes the
    /// output as `hw_key`. For TPM it passes the unsealed secret.
    pub fn add_password_slot(
        &mut self,
        rng: &mut dyn SecureRandom,
        factor: Factor,
        cost: KdfCost,
        password: &str,
        hw_key: Option<&HwKey>,
        label: &str,
    ) -> Result<SlotId, Error> {
        if !factor.is_daily_use() || self.is_collection() {
            return Err(Error::FactorMismatch);
        }
        self.check_room()?;
        let meta = KeyslotMeta {
            id: rng::array(rng)?,
            kdf: Some(Argon2Params {
                m_kib: cost.m_kib,
                t: cost.t,
                p: cost.p,
                salt: rng::array(rng)?,
            }),
            salt: rng::array(rng)?,
            factor,
        };
        meta.validate()?;
        let kek = derive_kek(&meta, &Unlock::Password { password, hw_key })?;
        self.push_slot(rng, kek, meta, label)
    }

    /// Enroll a recovery slot and return its code, to be shown once.
    pub fn add_recovery_slot(
        &mut self,
        rng: &mut dyn SecureRandom,
        label: &str,
    ) -> Result<(SlotId, RecoveryCode), Error> {
        self.check_room()?;
        let secret = Key::from_bytes(rng::array(rng)?);
        let meta = KeyslotMeta {
            id: rng::array(rng)?,
            kdf: None,
            salt: rng::array(rng)?,
            factor: Factor::Recovery,
        };
        let kek = recovery_kek(&secret, &meta);
        let id = self.push_slot(rng, kek, meta, label)?;
        Ok((id, RecoveryCode::encode(&secret)))
    }

    fn push_slot(
        &mut self,
        rng: &mut dyn SecureRandom,
        kek: Key,
        meta: KeyslotMeta,
        label: &str,
    ) -> Result<SlotId, Error> {
        let id = meta.id;
        let slot = wrap_slot(rng, &self.vault_id, &kek, meta, &self.vault_key)?;
        self.slots.push(slot);
        if !label.is_empty() {
            self.slot_labels.push((id, label.to_owned()));
        }
        Ok(id)
    }

    /// Remove a slot without rotating the vault key (section 6.3). Use
    /// [`Vault::revoke`] when the factor may be compromised.
    pub fn remove_slot(&mut self, id: &SlotId) -> Result<(), Error> {
        let pos = self
            .slots
            .iter()
            .position(|s| &s.meta.id == id)
            .ok_or(Error::NotFound)?;
        let daily_left = self
            .slots
            .iter()
            .enumerate()
            .filter(|(i, s)| *i != pos && s.meta.factor.opens_vault())
            .count();
        if daily_left == 0 {
            return Err(Error::LastSlot);
        }
        self.slots.remove(pos);
        self.slot_labels.retain(|(i, _)| i != id);
        self.note_removed(&[*id]);
        Ok(())
    }

    /// Check that `cred` opens slot `id` of this vault, changing nothing: the
    /// proof of a factor before a step that must come before the key
    /// rotation (device-management.md 4.2 step 1).
    pub fn check_slot(&self, id: &SlotId, cred: &Unlock<'_>) -> Result<(), Error> {
        let slot = self
            .slots
            .iter()
            .find(|s| &s.meta.id == id)
            .ok_or(Error::NotFound)?;
        let kek = derive_kek(&slot.meta, cred)?;
        unwrap_slot(&self.vault_id, &kek, slot).map(|_| ())
    }

    /// Revoke factors by rotating the vault key (section 6.4). Every slot in
    /// `keep` is re-wrapped under the new key, after proving its credential
    /// still unwraps the current key; every other slot is removed. Returns the
    /// removed slot IDs, for the caller to list for re-enrollment.
    pub fn revoke(
        &mut self,
        rng: &mut dyn SecureRandom,
        keep: &[(SlotId, Unlock<'_>)],
    ) -> Result<Vec<SlotId>, Error> {
        let new_key = Key::from_bytes(rng::array(rng)?);
        let mut kept = Vec::with_capacity(keep.len());
        for (id, cred) in keep {
            let slot = self
                .slots
                .iter()
                .find(|s| &s.meta.id == id)
                .ok_or(Error::NotFound)?;
            let kek = derive_kek(&slot.meta, cred)?;
            unwrap_slot(&self.vault_id, &kek, slot)?;
            kept.push(wrap_slot(
                rng,
                &self.vault_id,
                &kek,
                slot.meta.clone(),
                &new_key,
            )?);
        }
        if !kept.iter().any(|s| s.meta.factor.is_daily_use()) {
            return Err(Error::LastSlot);
        }

        // Fresh item keys as well: the old ones may be in the hands of whoever
        // the revoke is about, and edits made later must not be readable with
        // them.
        let items = self.rewrap_items(rng, &new_key)?;

        let removed: Vec<SlotId> = self
            .slots
            .iter()
            .map(|s| s.meta.id)
            .filter(|id| !kept.iter().any(|k| &k.meta.id == id))
            .collect();
        self.slot_labels.retain(|(i, _)| !removed.contains(i));
        self.note_removed(&removed);
        self.slots = kept;
        self.items = items;
        self.retire_key();
        self.vault_key = new_key;
        self.key_epoch = self.key_epoch.saturating_add(1);
        Ok(removed)
    }

    /// Every item with a fresh item key wrapped under `new_key`, for a key
    /// rotation.
    pub(crate) fn rewrap_items(
        &self,
        rng: &mut dyn SecureRandom,
        new_key: &Key,
    ) -> Result<Vec<ItemRecord>, Error> {
        let mut items = Vec::with_capacity(self.items.len());
        for rec in &self.items {
            let old_key = self.unwrap_item_key(rec)?;
            let data = crypto::open(
                &old_key,
                &rec.data_nonce,
                &rec.data_commit,
                &rec.data_ciphertext,
                &item_data_aad(&self.vault_id, &rec.item_id, rec.version),
            )
            .map_err(|_| Error::CorruptItem)?;
            let item_key = Key::from_bytes(rng::array(rng)?);
            let sealed = crypto::seal(
                rng,
                new_key,
                &item_key_aad(&self.vault_id, &rec.item_id),
                item_key.as_bytes(),
            )?;
            let fresh = crypto::seal(
                rng,
                &item_key,
                &item_data_aad(&self.vault_id, &rec.item_id, rec.version),
                &data,
            )?;
            let mut rec = rec.clone();
            rec.key_nonce = sealed.nonce;
            rec.key_commit = sealed.commit;
            rec.wrapped_item_key = sealed.ciphertext.try_into().map_err(|_| Error::Malformed)?;
            rec.data_nonce = fresh.nonce;
            rec.data_commit = fresh.commit;
            rec.data_ciphertext = fresh.ciphertext;
            items.push(rec);
        }
        Ok(items)
    }

    /// Fingerprint of a vault key. Only a holder of the key can compute it.
    pub(crate) fn key_fingerprint(&self, key: &Key) -> [u8; 32] {
        crypto::hmac(key, &[b"vault/retired/v1", &self.vault_id])
    }

    /// Record the current vault key as retired. Call before replacing it.
    pub(crate) fn retire_key(&mut self) {
        let fp = self.key_fingerprint(&self.vault_key);
        if let Err(i) = self.retired_keys.binary_search(&fp) {
            self.retired_keys.insert(i, fp);
        }
    }

    pub(crate) fn note_removed(&mut self, ids: &[SlotId]) {
        self.removed_slots.extend_from_slice(ids);
        self.removed_slots.sort_unstable();
        self.removed_slots.dedup();
    }

    /// A fresh random item ID.
    pub fn new_item_id(&self, rng: &mut dyn SecureRandom) -> Result<ItemId, Error> {
        rng::array(rng)
    }

    /// IDs of all items.
    pub fn item_ids(&self) -> impl Iterator<Item = &ItemId> {
        self.items.iter().map(|r| &r.item_id)
    }

    pub(crate) fn unwrap_item_key(&self, rec: &ItemRecord) -> Result<Key, Error> {
        let pt = crypto::open(
            &self.vault_key,
            &rec.key_nonce,
            &rec.key_commit,
            &rec.wrapped_item_key,
            &item_key_aad(&self.vault_id, &rec.item_id),
        )
        .map_err(|_| Error::CorruptItem)?;
        to_key(&pt).ok_or(Error::CorruptItem)
    }

    /// Insert or replace an item's data. The data is opaque to this crate; its
    /// structure is specified separately (`docs/items.md`).
    pub fn put_item(
        &mut self,
        rng: &mut dyn SecureRandom,
        id: &ItemId,
        data: &[u8],
    ) -> Result<(), Error> {
        let existing = self.items.iter().position(|r| &r.item_id == id);
        // Every write gets a fresh item key, so someone who learned an item's
        // old key (from a copy of the file made before a revoke) cannot read
        // what the item says now.
        let version = existing.map_or(1, |i| self.items[i].version + 1);
        let item_key = Key::from_bytes(rng::array(rng)?);
        let s = crypto::seal(
            rng,
            &self.vault_key,
            &item_key_aad(&self.vault_id, id),
            item_key.as_bytes(),
        )?;
        let wrapped: [u8; 48] = s.ciphertext.try_into().map_err(|_| Error::Malformed)?;
        let key_part = (s.nonce, s.commit, wrapped);
        let data = crypto::seal(
            rng,
            &item_key,
            &item_data_aad(&self.vault_id, id, version),
            data,
        )?;
        let rec = ItemRecord {
            item_id: *id,
            version,
            key_nonce: key_part.0,
            key_commit: key_part.1,
            wrapped_item_key: key_part.2,
            data_nonce: data.nonce,
            data_commit: data.commit,
            data_ciphertext: data.ciphertext,
        };
        match existing {
            Some(i) => self.items[i] = rec,
            None => self.items.push(rec),
        }
        let mut clock = self.clocks.remove(id).unwrap_or_default();
        // An ID that comes back after a delete must outrank its tombstone.
        if let Some(t) = self.tombstones.remove(id) {
            clock = clock.join(&t);
        }
        clock.bump(self.device);
        self.clocks.insert(*id, clock);
        Ok(())
    }

    /// Decrypt an item's data.
    pub fn get_item(&self, id: &ItemId) -> Result<SecretVec, Error> {
        let rec = self
            .items
            .iter()
            .find(|r| &r.item_id == id)
            .ok_or(Error::NotFound)?;
        let key = self.unwrap_item_key(rec)?;
        crypto::open(
            &key,
            &rec.data_nonce,
            &rec.data_commit,
            &rec.data_ciphertext,
            &item_data_aad(&self.vault_id, id, rec.version),
        )
        .map_err(|_| Error::CorruptItem)
    }

    /// Delete an item.
    pub fn remove_item(&mut self, id: &ItemId) -> Result<(), Error> {
        let pos = self
            .items
            .iter()
            .position(|r| &r.item_id == id)
            .ok_or(Error::NotFound)?;
        self.items.remove(pos);
        let mut clock = self.clocks.remove(id).unwrap_or_default();
        if let Some(t) = self.tombstones.get(id) {
            clock = clock.join(t);
        }
        clock.bump(self.device);
        self.tombstones.insert(*id, clock);
        Ok(())
    }

    /// Encode the vault as file bytes, incrementing the generation counter.
    /// The caller writes them atomically (section 6.5) and should then
    /// test-unlock any slot it just enrolled.
    pub fn to_bytes(&mut self, rng: &mut dyn SecureRandom) -> Result<Vec<u8>, Error> {
        if !self.slots.iter().any(|s| s.meta.factor.opens_vault()) {
            return Err(Error::LastSlot);
        }
        self.generation = self.generation.checked_add(1).ok_or(Error::Malformed)?;

        let header = Header {
            vault_id: self.vault_id,
            aead: AEAD_XCHACHA20POLY1305,
            slots: self.slots.clone(),
        };
        let header_bytes = format::encode(&header);
        if header_bytes.len() > MAX_HEADER_LEN {
            return Err(Error::Malformed);
        }
        let prefix = format::prefix(header_bytes.len());
        let header_mac = crypto::hmac(
            &header_key(&self.vault_key, &self.vault_id),
            &[&prefix, &header_bytes],
        );

        let encoded = self.encode_body();
        let mut plain = Zeroizing::new(vec![0u8; padded_len(8 + encoded.len())]);
        plain[..8].copy_from_slice(&(encoded.len() as u64).to_le_bytes());
        plain[8..8 + encoded.len()].copy_from_slice(&encoded);
        let sealed = crypto::seal(
            rng,
            &body_key(&self.vault_key, &self.vault_id),
            &body_aad(&self.vault_id, &header_mac),
            &plain,
        )?;
        let body_bytes = format::encode(&SealedBody {
            nonce: sealed.nonce,
            commit: sealed.commit,
            ciphertext: sealed.ciphertext,
        });
        Ok(format::assemble(&header_bytes, &header_mac, &body_bytes))
    }
}

const _: () = assert!(32 + TAG_LEN == 48);
