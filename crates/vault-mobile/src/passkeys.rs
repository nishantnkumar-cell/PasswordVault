//! Passkeys for the phones' system passkey providers: the iOS AutoFill
//! extension (iOS 17 and later) and the Android credential provider
//! (Android 14 and later). The operating system has already checked which
//! website is asking and built `clientDataJSON`; it passes the relying party
//! ID and the hash of that JSON. The app asks the user (Face ID, Touch ID,
//! fingerprint or the master password) before calling these.

use vault_core::OsRandom;
use vault_core::item::{ItemData, ItemKind, KeyData};
use vault_core::passkey;

use crate::{ItemId, MobileError, R, VaultSession, hex, invalid, item_id, now};

/// A passkey the provider can offer: what the system's passkey list needs.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PasskeyIdentity {
    /// Hex item ID.
    pub item_id: String,
    /// The website (relying party ID), such as `example.com`.
    pub rp_id: String,
    /// The account name shown to the user.
    pub user_name: String,
    /// The credential ID the website knows it by.
    pub credential_id: Vec<u8>,
    /// The website's identifier for the account.
    pub user_handle: Vec<u8>,
}

/// A passkey just made and saved: what the website is told.
#[derive(Debug, Clone, uniffi::Record)]
pub struct PasskeyMade {
    /// Hex item ID of the new passkey.
    pub item_id: String,
    pub credential_id: Vec<u8>,
    /// CBOR `attestationObject`, format `none`.
    pub attestation_object: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    /// DER `SubjectPublicKeyInfo` (Android's JSON response wants it).
    pub public_key: Vec<u8>,
}

/// A signed sign-in.
#[derive(Debug, Clone, uniffi::Record)]
pub struct PasskeySigned {
    pub credential_id: Vec<u8>,
    pub user_handle: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    /// DER ECDSA signature over `authenticatorData || clientDataHash`.
    pub signature: Vec<u8>,
}

/// A relying party ID the system passed: a host name, nothing more.
fn check_rp_id(rp_id: &str) -> R<String> {
    let rp = rp_id.trim().trim_end_matches('.').to_ascii_lowercase();
    let ok = !rp.is_empty()
        && rp.len() <= 253
        && rp.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    if ok {
        Ok(rp)
    } else {
        Err(invalid("That website name can't have a passkey."))
    }
}

fn hash32(client_data_hash: &[u8]) -> R<[u8; 32]> {
    client_data_hash
        .try_into()
        .map_err(|_| invalid("The sign-in request was not in the expected form."))
}

impl VaultSession {
    /// Every passkey item with its key, not in the trash.
    fn passkey_items(&self) -> Vec<(ItemId, ItemData)> {
        let v = self.lock();
        v.item_ids()
            .filter_map(|id| {
                let item = Self::read(&v, id).ok()?;
                matches!(item.key, Some(KeyData::Passkey(_))).then_some((*id, item))
            })
            .collect()
    }
}

fn identity(id: &ItemId, item: &ItemData) -> Option<PasskeyIdentity> {
    let Some(KeyData::Passkey(k)) = &item.key else {
        return None;
    };
    Some(PasskeyIdentity {
        item_id: hex(id),
        rp_id: k.rp_id.clone(),
        user_name: item.username.clone(),
        credential_id: k.credential_id.clone(),
        user_handle: k.user_handle.clone(),
    })
}

#[uniffi::export]
impl VaultSession {
    /// Every passkey, for the system's list of suggestions (iOS's credential
    /// identity store).
    pub fn passkey_identities(&self) -> Vec<PasskeyIdentity> {
        self.passkey_items()
            .iter()
            .filter_map(|(id, item)| identity(id, item))
            .collect()
    }

    /// The passkeys for `rp_id`; with `allow` given (credential IDs the
    /// website accepts), only those.
    pub fn passkeys_for(&self, rp_id: String, allow: Vec<Vec<u8>>) -> R<Vec<PasskeyIdentity>> {
        let rp = check_rp_id(&rp_id)?;
        Ok(self
            .passkey_identities()
            .into_iter()
            .filter(|p| p.rp_id == rp && (allow.is_empty() || allow.contains(&p.credential_id)))
            .collect())
    }

    /// Make and save a passkey for `rp_id` after the user agreed (and, if
    /// `user_verified`, proved who they are). Refused when the vault already
    /// holds one of the website's `exclude` credentials for this account.
    /// Call `to_bytes` and save the file afterwards, before answering the
    /// website.
    pub fn passkey_create(
        &self,
        rp_id: String,
        user_handle: Vec<u8>,
        user_name: String,
        user_display_name: String,
        exclude: Vec<Vec<u8>>,
        user_verified: bool,
    ) -> R<PasskeyMade> {
        let rp = check_rp_id(&rp_id)?;
        if self
            .passkey_identities()
            .iter()
            .any(|p| p.rp_id == rp && exclude.contains(&p.credential_id))
        {
            return Err(invalid("A passkey for this account is already saved."));
        }
        let made = passkey::create(
            &mut OsRandom,
            &rp,
            &user_handle,
            &user_display_name,
            user_verified,
        )
        .map_err(|e| invalid(format!("Passkey: {e}")))?;
        let credential_id = made.passkey.credential_id.clone();
        let account = if user_name.trim().is_empty() {
            user_display_name.trim().to_owned()
        } else {
            user_name.trim().to_owned()
        };
        let mut item = ItemData::for_passkey(made.passkey, &account);
        let t = now();
        item.created = t;
        item.modified = t;
        let mut v = self.lock();
        let id = v.new_item_id(&mut OsRandom)?;
        v.put_item(&mut OsRandom, &id, &item.to_bytes())?;
        Ok(PasskeyMade {
            item_id: hex(&id),
            credential_id,
            attestation_object: made.attestation_object,
            authenticator_data: made.authenticator_data,
            public_key: made.public_key,
        })
    }

    /// Sign a sign-in to `rp_id` with the passkey `item_id`, after the user
    /// agreed. `client_data_hash` is the SHA-256 the system passed.
    pub fn passkey_sign(
        &self,
        item_id_hex: String,
        rp_id: String,
        client_data_hash: Vec<u8>,
        user_verified: bool,
    ) -> R<PasskeySigned> {
        let rp = check_rp_id(&rp_id)?;
        let id = item_id(&item_id_hex)?;
        let hash = hash32(&client_data_hash)?;
        let v = self.lock();
        let item = Self::read(&v, &id)?;
        let Some(KeyData::Passkey(key)) = &item.key else {
            return Err(MobileError::NotFound);
        };
        // The website asking must be the one the passkey was made for.
        if key.rp_id != rp {
            return Err(invalid("This passkey is for another website."));
        }
        let signed = key
            .assert(&hash, user_verified)
            .map_err(|e| invalid(format!("Passkey: {e}")))?;
        Ok(PasskeySigned {
            credential_id: key.credential_id.clone(),
            user_handle: key.user_handle.clone(),
            authenticator_data: signed.authenticator_data,
            signature: signed.signature,
        })
    }
}

/// Whether this item may be edited on the phone: a passkey is made by its
/// website and only shown or deleted.
pub(crate) fn editable(item: &ItemData) -> bool {
    item.kind != ItemKind::Passkey
}
