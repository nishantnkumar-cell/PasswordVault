//! Passkeys for the phones' system passkey providers: the iOS AutoFill
//! extension (iOS 17 and later) and the Android credential provider
//! (Android 14 and later). The operating system has already checked which
//! website is asking and built `clientDataJSON`; it passes the relying party
//! ID and the hash of that JSON. The app asks the user (Face ID, Touch ID,
//! fingerprint or the master password) before calling these.
//!
//! Also here: the PRF and largeBlob extensions, related origin requests, and
//! moving passkeys to and from other password managers in the Credential
//! Exchange Format (CXF).

use data_encoding::BASE64URL_NOPAD;
use serde_json::{Value, json};
use vault_core::OsRandom;
use vault_core::item::{CustomField, FieldKind, ItemData, ItemKind, KeyData};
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

/// What the PRF extension answers: one or two 32-byte values.
#[derive(Debug, Clone, uniffi::Record)]
pub struct PrfOutput {
    pub first: Vec<u8>,
    pub second: Option<Vec<u8>>,
}

/// What importing a CXF file did.
#[derive(Debug, Clone, uniffi::Record)]
pub struct CxfImport {
    /// Passkeys added.
    pub imported: u32,
    /// Passkeys already in the vault (same credential ID).
    pub duplicates: u32,
    /// Entries that are not passkeys, or whose key is not ES256 (P-256).
    pub skipped: u32,
}

/// The name of the custom field that holds a passkey's large blob.
const LARGE_BLOB_FIELD: &str = "largeBlob";
/// Most bytes a large blob may hold (WebAuthn asks authenticators for at
/// least 1024).
pub const MAX_LARGE_BLOB: usize = 4096;
/// Most passkeys one CXF file may add.
const MAX_CXF_IMPORT: usize = 5000;
/// `exporterRpId` of files made here: a reserved name, not a website.
const CXF_EXPORTER: &str = "secret-vault.invalid";

/// Whether a page at `origin` may use `rp_id` through the website's
/// `/.well-known/webauthn` file (WebAuthn level 3, related origin requests):
/// the text must list the origin, and at most five distinct registrable
/// domain labels count. The app fetches the file (HTTPS, no redirects) and
/// passes its text; the caller must already have checked that `origin` came
/// from the browser.
#[uniffi::export]
pub fn related_origin_allowed(origin: String, rp_id: String, well_known: String) -> bool {
    use vault_core::origin::Origin;
    let Ok(rp) = check_rp_id(&rp_id) else {
        return false;
    };
    let Some(page) = Origin::parse(&origin).filter(|o| o.scheme == "https") else {
        return false;
    };
    if page.registrable_domain().is_none() || page.host == rp {
        return false;
    }
    let Ok(Value::Object(doc)) = serde_json::from_str::<Value>(&well_known) else {
        return false;
    };
    let Some(Value::Array(list)) = doc.get("origins") else {
        return false;
    };
    let mut labels: Vec<String> = Vec::new();
    for entry in list.iter().filter_map(Value::as_str) {
        let Some(o) = Origin::parse(entry).filter(|o| o.scheme == "https") else {
            continue;
        };
        let Some(domain) = o.registrable_domain() else {
            continue;
        };
        let label = domain.split('.').next().unwrap_or(domain).to_owned();
        if !labels.contains(&label) {
            if labels.len() >= 5 {
                continue;
            }
            labels.push(label);
        }
        if o == page {
            return true;
        }
    }
    false
}

fn blob_of(item: &ItemData) -> Option<Vec<u8>> {
    let f = item.fields.iter().find(|f| f.name == LARGE_BLOB_FIELD)?;
    BASE64URL_NOPAD.decode(f.value.as_bytes()).ok()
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

    /// The PRF extension for the passkey `item_id_hex`, after the user agreed:
    /// a value for each salt (`first`, and `second` if asked), the same on
    /// every device that holds the passkey. Sites use it to derive an
    /// encryption key; the passkey itself never leaves the vault.
    pub fn passkey_prf(
        &self,
        item_id_hex: String,
        rp_id: String,
        first: Vec<u8>,
        second: Option<Vec<u8>>,
    ) -> R<PrfOutput> {
        let rp = check_rp_id(&rp_id)?;
        let id = item_id(&item_id_hex)?;
        let v = self.lock();
        let item = Self::read(&v, &id)?;
        let Some(KeyData::Passkey(key)) = &item.key else {
            return Err(MobileError::NotFound);
        };
        if key.rp_id != rp {
            return Err(invalid("This passkey is for another website."));
        }
        Ok(PrfOutput {
            first: key.prf(&first).to_vec(),
            second: second.map(|s| key.prf(&s).to_vec()),
        })
    }

    /// The large blob a website stored with this passkey, if any.
    pub fn passkey_large_blob(&self, item_id_hex: String, rp_id: String) -> R<Option<Vec<u8>>> {
        let rp = check_rp_id(&rp_id)?;
        let id = item_id(&item_id_hex)?;
        let v = self.lock();
        let item = Self::read(&v, &id)?;
        match &item.key {
            Some(KeyData::Passkey(k)) if k.rp_id == rp => Ok(blob_of(&item)),
            Some(KeyData::Passkey(_)) => Err(invalid("This passkey is for another website.")),
            _ => Err(MobileError::NotFound),
        }
    }

    /// Store a website's large blob with the passkey (kept as a hidden field
    /// named `largeBlob`, so it syncs and older versions keep it). Call
    /// `to_bytes` and save the file afterwards.
    pub fn passkey_set_large_blob(
        &self,
        item_id_hex: String,
        rp_id: String,
        blob: Vec<u8>,
    ) -> R<()> {
        let rp = check_rp_id(&rp_id)?;
        if blob.len() > MAX_LARGE_BLOB {
            return Err(invalid(
                "That data is too large for a passkey (4096 bytes at most).",
            ));
        }
        let id = item_id(&item_id_hex)?;
        let mut v = self.lock();
        let mut item = Self::read(&v, &id)?;
        match &item.key {
            Some(KeyData::Passkey(k)) if k.rp_id == rp => {}
            Some(KeyData::Passkey(_)) => {
                return Err(invalid("This passkey is for another website."));
            }
            _ => return Err(MobileError::NotFound),
        }
        item.fields.retain(|f| f.name != LARGE_BLOB_FIELD);
        if !blob.is_empty() {
            item.fields.push(CustomField {
                name: LARGE_BLOB_FIELD.into(),
                value: BASE64URL_NOPAD.encode(&blob),
                kind: FieldKind::Hidden,
            });
        }
        item.modified = now();
        v.put_item(&mut OsRandom, &id, &item.to_bytes())?;
        Ok(())
    }

    /// Every passkey as a Credential Exchange Format (CXF) file, for moving
    /// them to another password manager. The file holds the passkeys' keys in
    /// plain text: the app must say so, and the user must delete it after.
    /// Passkeys are not quantum-safe (ES256), as the apps say beside them.
    pub fn passkeys_export_cxf(&self) -> R<String> {
        let items = self.passkey_items();
        let mut out = Vec::new();
        for (id, item) in &items {
            let Some(KeyData::Passkey(k)) = &item.key else {
                continue;
            };
            let der = k
                .private_key_pkcs8()
                .map_err(|e| invalid(format!("Passkey: {e}")))?;
            let mut cred = json!({
                "type": "passkey",
                "credentialId": BASE64URL_NOPAD.encode(&k.credential_id),
                "rpId": k.rp_id,
                "userName": item.username,
                "userDisplayName": k.user_display_name,
                "userHandle": BASE64URL_NOPAD.encode(&k.user_handle),
                "key": BASE64URL_NOPAD.encode(&der),
            });
            if let Some(blob) = blob_of(item) {
                cred["fido2Extensions"] =
                    json!({ "largeBlob": { "blob": BASE64URL_NOPAD.encode(&blob) } });
            }
            out.push(json!({
                "id": BASE64URL_NOPAD.encode(id),
                "creationAt": item.created,
                "modifiedAt": item.modified,
                "title": k.rp_id,
                "subtitle": item.username,
                "credentials": [cred],
            }));
        }
        let doc = json!({
            "version": { "major": 1, "minor": 0 },
            "exporterRpId": CXF_EXPORTER,
            "exporterDisplayName": "Secret Vault",
            "timestamp": now(),
            "accounts": [{
                "id": BASE64URL_NOPAD.encode(&self.lock().vault_id()),
                "username": "",
                "email": "",
                "fullName": "",
                "collections": [],
                "items": out,
            }],
        });
        serde_json::to_string_pretty(&doc).map_err(|_| invalid("Could not write the file."))
    }

    /// Add the passkeys in a CXF file from another password manager. Only
    /// ES256 (P-256) keys can be kept; anything else is counted as skipped.
    /// Save the vault afterwards, then delete the file: it holds the keys.
    pub fn passkeys_import_cxf(&self, json_text: String) -> R<CxfImport> {
        let json_text = zeroize::Zeroizing::new(json_text);
        let doc: Value = serde_json::from_str(&json_text)
            .map_err(|_| invalid("That is not a Credential Exchange file (JSON)."))?;
        let major = doc.pointer("/version/major").and_then(Value::as_u64);
        if major != Some(1) {
            return Err(invalid(
                "That file is a different version of the Credential Exchange Format than this app reads (1.x).",
            ));
        }
        let accounts = doc
            .get("accounts")
            .and_then(Value::as_array)
            .ok_or_else(|| invalid("The file has no accounts in it."))?;
        let mut seen: Vec<Vec<u8>> = self
            .passkey_identities()
            .into_iter()
            .map(|p| p.credential_id)
            .collect();
        let mut added = Vec::new();
        let (mut duplicates, mut skipped) = (0u32, 0u32);
        let b64 = |c: &Value, k: &str| {
            c.get(k).and_then(Value::as_str).and_then(|t| {
                BASE64URL_NOPAD
                    .decode(t.trim_end_matches('=').as_bytes())
                    .ok()
            })
        };
        for item in accounts
            .iter()
            .filter_map(|a| a.get("items").and_then(Value::as_array))
            .flatten()
        {
            let created = item.get("creationAt").and_then(Value::as_u64);
            let modified = item.get("modifiedAt").and_then(Value::as_u64);
            for c in item
                .get("credentials")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                if c.get("type").and_then(Value::as_str) != Some("passkey") {
                    skipped += 1;
                    continue;
                }
                let parsed = (|| {
                    let rp = check_rp_id(c.get("rpId")?.as_str()?).ok()?;
                    let cred_id = b64(c, "credentialId")?;
                    let handle = b64(c, "userHandle")?;
                    let der = zeroize::Zeroizing::new(b64(c, "key")?);
                    let display = c
                        .get("userDisplayName")
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let key = vault_core::passkey::Passkey::from_pkcs8(
                        &rp, &cred_id, &handle, display, &der,
                    )
                    .ok()?;
                    let name = c.get("userName").and_then(Value::as_str).unwrap_or("");
                    let blob = c
                        .pointer("/fido2Extensions/largeBlob/blob")
                        .and_then(Value::as_str)
                        .and_then(|t| BASE64URL_NOPAD.decode(t.as_bytes()).ok())
                        .filter(|b| b.len() <= MAX_LARGE_BLOB);
                    Some((key, name.to_owned(), blob))
                })();
                let Some((key, name, blob)) = parsed else {
                    skipped += 1;
                    continue;
                };
                if seen.contains(&key.credential_id) {
                    duplicates += 1;
                    continue;
                }
                seen.push(key.credential_id.clone());
                if added.len() >= MAX_CXF_IMPORT {
                    return Err(invalid("That file holds too many passkeys."));
                }
                let account = if name.trim().is_empty() {
                    key.user_display_name.trim().to_owned()
                } else {
                    name.trim().to_owned()
                };
                let mut it = ItemData::for_passkey(key, &account);
                it.created = created.unwrap_or_else(now);
                it.modified = modified.unwrap_or_else(now);
                if let Some(b) = blob {
                    it.fields.push(CustomField {
                        name: LARGE_BLOB_FIELD.into(),
                        value: BASE64URL_NOPAD.encode(&b),
                        kind: FieldKind::Hidden,
                    });
                }
                added.push(it);
            }
        }
        let mut v = self.lock();
        for it in &added {
            let id = v.new_item_id(&mut OsRandom)?;
            v.put_item(&mut OsRandom, &id, &it.to_bytes())?;
        }
        Ok(CxfImport {
            imported: added.len() as u32,
            duplicates,
            skipped,
        })
    }
}

/// Whether this item may be edited on the phone: a passkey is made by its
/// website and only shown or deleted.
pub(crate) fn editable(item: &ItemData) -> bool {
    item.kind != ItemKind::Passkey
}
