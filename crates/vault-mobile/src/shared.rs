//! Shared collections on the phone (docs/sharing.md): a small vault of its
//! own that a family shares through cloud sync, opened with this person's
//! sharing identity next to their own vault.
//!
//! The person's own vault holds their sharing identity and the collections
//! they belong to as vault settings, in the same bytes `vaultd` writes
//! (`shared::IdentitySetting` and `shared::Joined` there), so a collection
//! joined on a computer shows up here and the other way round.
//!
//! The apps keep each collection's encrypted file in their private storage
//! and pass bytes in and out, as for the person's own vault:
//! [`VaultSession::shared_load`] opens a stored copy and
//! [`VaultSession::shared_bytes`] returns the copy to store after a change.
//! Joining and leaving, and the owner's work (adding and removing people,
//! renaming, deleting) are done as on a computer: a phone is a member's
//! device. Moving an item between the person's own vault and a collection
//! is supported both ways.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use vault_cloud::{Fetched, JoinLink, Mailbox, OwnCa, Saved, Server};
use vault_core::identity::{Identity, PublicIdentity};
use vault_core::item::ItemMerge;
use vault_core::{OsRandom, ParsedVault, Vault};
use vault_ipc::CloudDevice;
use zeroize::Zeroize;

use crate::{
    ItemDetail, ItemEdit, ItemSummary, MobileError, R, TotpCode, VaultSession, hex, invalid,
    item_id, unhex,
};

/// The person's own vault setting with their sharing identity.
const IDENTITY_SETTING: &str = "sharing-identity";
/// The person's own vault setting listing the collections they belong to.
const JOINED_SETTING: &str = "shared-collections";
/// Prefix of a sharing card.
const CARD_PREFIX: &str = "svcard1.";

/// Layout and order of `vaultd`'s `IdentitySetting`; changing either breaks
/// vaults that hold one (`identity_setting_bytes_are_stable`).
#[derive(Serialize, Deserialize)]
struct IdentitySetting {
    seed: [u8; 32],
    name: String,
}

impl Drop for IdentitySetting {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

/// Layout and order of `vaultd`'s `Joined`.
#[derive(Serialize, Deserialize, Clone)]
struct Joined {
    id: [u8; 16],
    owner: [u8; 32],
    name: String,
    device: CloudDevice,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct Card {
    #[allow(dead_code)]
    name: String,
    pub(crate) identity: PublicIdentity,
}

/// One opened collection. Lives as long as the session.
struct Open {
    joined: Joined,
    vault: Option<Vault>,
    /// Why it cannot be opened or the last copy was refused.
    error: Option<String>,
    /// The server's version at the last sync, so the next one can ask "has
    /// it changed?" without downloading.
    version: Option<u64>,
    /// Changed here since the last upload.
    dirty: bool,
    last_sync: Option<u64>,
}

/// The collections of one session.
#[derive(Default)]
pub(crate) struct Collections {
    open: BTreeMap<[u8; 16], Open>,
}

/// A person in a collection.
#[derive(Debug, Clone, uniffi::Record)]
pub struct MemberView {
    /// The name the owner gave them.
    pub name: String,
    /// Read aloud to confirm it is the right person.
    pub safety: String,
}

/// A shared collection as the app shows it.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SharedInfo {
    /// Hex collection ID.
    pub id: String,
    /// The collection's name.
    pub name: String,
    /// This person made it. Only a computer can change its members.
    pub owner: bool,
    /// Everyone in it, owner first, when it could be opened.
    pub members: Vec<MemberView>,
    /// How many items it holds.
    pub items: u32,
    /// Why it cannot be used right now, in a sentence.
    pub error: Option<String>,
    /// Seconds since the Unix epoch of the last successful sync this session.
    pub last_sync: Option<u64>,
    /// This device's mailbox access, to keep with the stored file
    /// when the apps want it (opaque text).
    pub server: String,
}

/// What a sync of one collection did.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SharedSync {
    /// The collection changed: save [`VaultSession::shared_bytes`] and reload.
    pub changed: bool,
    /// Items edited by two people at once (both versions kept).
    pub conflicts: u32,
}

/// The text a person sends to a collection's owner to be added.
#[derive(Debug, Clone, uniffi::Record)]
pub struct SharingCard {
    /// Starts with `svcard1.`.
    pub card: String,
    /// The name others see.
    pub name: String,
    /// Read aloud, the same on every device of this person.
    pub safety: String,
    /// Hex fingerprint.
    pub fingerprint: String,
}

fn now() -> u64 {
    crate::now()
}

fn card_text(name: &str, identity: &PublicIdentity) -> R<String> {
    let bytes = postcard::to_allocvec(&Card {
        name: name.to_owned(),
        identity: identity.clone(),
    })
    .map_err(|_| invalid("Could not make the sharing card."))?;
    Ok(format!(
        "{CARD_PREFIX}{}",
        data_encoding::BASE64URL_NOPAD.encode(&bytes)
    ))
}

/// Open a collection's file with this person's identity and check that its
/// pinned owner signed its member list.
fn open_copy(bytes: &[u8], me: &Identity, j: &Joined) -> Result<Vault, String> {
    let p = ParsedVault::parse(bytes).map_err(|e| e.to_string())?;
    if p.vault_id() != j.id {
        return Err("the copy is a different shared collection".into());
    }
    let v = p.unlock_member(me).map_err(|e| match e {
        vault_core::Error::NotFound => {
            "You are no longer a member of this shared collection.".to_string()
        }
        e => e.to_string(),
    })?;
    v.collection_owned_by(&j.owner).map_err(|e| e.to_string())?;
    Ok(v)
}

fn identity_of(v: &Vault) -> Option<(Identity, String)> {
    let raw = v.setting(IDENTITY_SETTING)?;
    let s: IdentitySetting = postcard::from_bytes(raw).ok()?;
    Some((Identity::from_seed(s.seed), s.name.clone()))
}

fn joined_of(v: &Vault) -> Vec<Joined> {
    v.setting(JOINED_SETTING)
        .and_then(|raw| postcard::from_bytes(raw).ok())
        .unwrap_or_default()
}

fn set_joined(v: &mut Vault, list: &[Joined]) -> R<()> {
    let raw = postcard::to_allocvec(list).map_err(|_| invalid("Could not save the list."))?;
    v.set_setting(JOINED_SETTING, Some(&raw))?;
    Ok(())
}

fn info(id: &[u8; 16], o: &Open, me: &[u8; 32]) -> SharedInfo {
    let c = o.vault.as_ref().and_then(|v| v.collection().ok());
    SharedInfo {
        id: hex(id),
        name: c
            .as_ref()
            .map_or_else(|| o.joined.name.clone(), |c| c.name.clone()),
        owner: &o.joined.owner == me,
        members: c
            .as_ref()
            .map(|c| {
                c.members
                    .iter()
                    .map(|m| MemberView {
                        name: m.name.clone(),
                        safety: m.identity.safety_code(),
                    })
                    .collect()
            })
            .unwrap_or_default(),
        items: o.vault.as_ref().map_or(0, |v| v.item_ids().count() as u32),
        error: o.error.clone(),
        last_sync: o.last_sync,
        server: o.joined.device.server.clone(),
    }
}

impl VaultSession {
    fn me(&self) -> Option<(Identity, String)> {
        identity_of(&self.lock())
    }

    fn collections(&self) -> std::sync::MutexGuard<'_, Collections> {
        self.shared.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Run `f` on collection `id`'s open vault.
    fn with_shared<T>(&self, id: &str, f: impl FnOnce(&mut Open, &mut Vault) -> R<T>) -> R<T> {
        let id: [u8; 16] = unhex(id).ok_or_else(|| invalid("Unknown shared collection."))?;
        let mut all = self.collections();
        let o = all
            .open
            .get_mut(&id)
            .ok_or_else(|| invalid("Unknown shared collection."))?;
        let mut v = o.vault.take().ok_or_else(|| {
            invalid(
                o.error
                    .clone()
                    .unwrap_or_else(|| "This shared collection is not open.".into()),
            )
        })?;
        let r = f(o, &mut v);
        o.vault = Some(v);
        r
    }
}

#[uniffi::export]
impl VaultSession {
    /// The name this person's sharing identity has, if they made one (on a
    /// computer or here).
    pub fn sharing_name(&self) -> Option<String> {
        self.me().map(|(_, n)| n)
    }

    /// This person's sharing card, to send to a collection's owner. Makes
    /// the identity first if there is none (`name` is then required; it is
    /// what other members see). The own vault changes then: save it.
    pub fn sharing_card(&self, name: Option<String>) -> R<SharingCard> {
        if self.me().is_none() {
            let name = name
                .map(|n| n.trim().to_owned())
                .filter(|n| !n.is_empty() && n.chars().count() <= 64)
                .ok_or_else(|| {
                    invalid("Give the name others will see you as (up to 64 characters).")
                })?;
            let id = Identity::generate(&mut OsRandom)?;
            let raw = vault_ipc::to_secret_vec(&IdentitySetting {
                seed: *id.seed(),
                name,
            })
            .map_err(|_| invalid("Could not keep the sharing identity."))?;
            self.lock().set_setting(IDENTITY_SETTING, Some(&raw))?;
        }
        let (me, name) = self.me().ok_or_else(|| invalid("No sharing identity."))?;
        let pk = me.public();
        Ok(SharingCard {
            card: card_text(&name, &pk)?,
            name,
            safety: pk.safety_code(),
            fingerprint: hex(&pk.fingerprint()),
        })
    }

    /// The collections this person belongs to (from their own vault's list,
    /// on every device), with what is known of each.
    pub fn shared_list(&self) -> Vec<SharedInfo> {
        let listed = joined_of(&self.lock());
        let me = self.me().map(|(i, _)| i.public().fingerprint());
        let mut all = self.collections();
        all.open.retain(|id, _| listed.iter().any(|j| &j.id == id));
        let mut out = Vec::new();
        for j in listed {
            let o = all.open.entry(j.id).or_insert_with(|| Open {
                joined: j.clone(),
                vault: None,
                error: Some("Waiting for the first copy from the server.".into()),
                version: None,
                dirty: false,
                last_sync: None,
            });
            o.joined = j.clone();
            out.push(info(&j.id, o, &me.unwrap_or([0; 32])));
        }
        out
    }

    /// Open the stored copy of a collection (the bytes the app kept from
    /// [`Self::shared_bytes`]). A copy that cannot be opened is reported in
    /// the returned info, not as an error, so the others still load.
    pub fn shared_load(&self, id: String, bytes: Vec<u8>) -> R<SharedInfo> {
        let me = self.me().ok_or_else(|| invalid("No sharing identity."))?;
        let list = self.shared_list();
        let id_b: [u8; 16] = unhex(&id).ok_or_else(|| invalid("Unknown shared collection."))?;
        let mut all = self.collections();
        let o = all
            .open
            .get_mut(&id_b)
            .ok_or_else(|| invalid("Unknown shared collection."))?;
        match open_copy(&bytes, &me.0, &o.joined) {
            Ok(v) => {
                o.vault = Some(v);
                o.error = None;
            }
            Err(m) => o.error = Some(m),
        }
        drop(list);
        Ok(info(&id_b, o, &me.0.public().fingerprint()))
    }

    /// The encrypted file of a collection, to store after a change.
    pub fn shared_bytes(&self, id: String) -> R<Vec<u8>> {
        self.with_shared(&id, |_, v| Ok(v.to_bytes(&mut OsRandom)?))
    }

    /// Join a collection with an invite link from its owner. The owner has
    /// to have added this person's card first ([`Self::sharing_card`]). Adds
    /// the collection to the person's own vault, which changes: save it, and
    /// store [`Self::shared_bytes`] of the result.
    pub fn shared_join(&self, link: String, device_name: String) -> R<SharedInfo> {
        let link = JoinLink::parse(&link)?;
        if !link.shared {
            return Err(invalid(
                "This is a link to join your own vault on another device, not an invite to a shared collection.",
            ));
        }
        let (me, _) = self.me().ok_or_else(|| {
            invalid("Make your sharing card first and send it to the owner, who adds you.")
        })?;
        let fingerprint = me.public().fingerprint();
        let ca_pem = match &link.fingerprint {
            Some(f) => Some(OwnCa::fetch(&link.server, f)?.pem().to_owned()),
            None => None,
        };
        let server = Server::with_ca(&link.server, ca_pem.as_deref())?;
        let token = vault_cloud::random_token()?;
        // The server names this access after the person, as on a computer,
        // so the owner can tell which accesses belong to current members.
        let _ = device_name;
        let name = vault_cloud::share::device_name(&fingerprint);
        let device = server.join(&link, &token, &name)?;
        let access = CloudDevice {
            server: link.server.clone(),
            mailbox: link.mailbox.clone(),
            device,
            token,
            ca_cert: ca_pem,
        };
        let file = match Mailbox::from_device(&access)?.get(None)? {
            Fetched::File(_, bytes) => bytes,
            _ => {
                return Err(invalid(
                    "The shared collection is not on the server yet. Ask its owner to open the app on a computer, then try again with a new link.",
                ));
            }
        };
        let parsed = ParsedVault::parse(&file)?;
        let mut v = parsed.unlock_member(&me).map_err(|e| match e {
            vault_core::Error::NotFound => invalid(
                "You are not a member of this shared collection yet. Send your sharing card to its owner, ask them to add you, then use a new link.",
            ),
            e => e.into(),
        })?;
        let c = v.collection()?;
        v.set_device(self.device);
        let j = Joined {
            id: v.vault_id(),
            owner: c.owner,
            name: c.name.clone(),
            device: access,
        };
        let mut list = joined_of(&self.lock());
        list.retain(|x| x.id != j.id);
        list.push(j.clone());
        set_joined(&mut self.lock(), &list)?;
        let id = j.id;
        let mut all = self.collections();
        let open = Open {
            joined: j,
            vault: Some(v),
            error: None,
            version: None,
            dirty: false,
            last_sync: Some(now()),
        };
        let out = info(&id, &open, &fingerprint);
        all.open.insert(id, open);
        Ok(out)
    }

    /// Stop using a collection. A member gives up this person's access on
    /// the server and the collection leaves their list. Its owner cannot
    /// leave from a phone: leaving deletes it for everyone.
    pub fn shared_leave(&self, id: String) -> R<()> {
        let id_b: [u8; 16] = unhex(&id).ok_or_else(|| invalid("Unknown shared collection."))?;
        let me = self.me().map(|(i, _)| i.public().fingerprint());
        let mut list = joined_of(&self.lock());
        let j = list
            .iter()
            .find(|j| j.id == id_b)
            .cloned()
            .ok_or_else(|| invalid("Unknown shared collection."))?;
        if Some(j.owner) == me {
            return Err(invalid(
                "You made this collection. Leaving it deletes it for everyone, so do that on a computer.",
            ));
        }
        // Best effort: the server may already have removed this access.
        if let Ok(m) = Mailbox::from_device(&j.device) {
            let _ = m.remove_device(&j.device.device);
        }
        list.retain(|x| x.id != id_b);
        set_joined(&mut self.lock(), &list)?;
        self.collections().open.remove(&id_b);
        Ok(())
    }

    /// Merge with the server's copy and upload when it lacks something. The
    /// first call of a session downloads the file; later ones only ask
    /// whether it changed. A problem is returned as an error and also kept in
    /// [`SharedInfo::error`] for the list.
    pub fn shared_sync(&self, id: String) -> R<SharedSync> {
        let (me, _) = self.me().ok_or_else(|| invalid("No sharing identity."))?;
        let id_b: [u8; 16] = unhex(&id).ok_or_else(|| invalid("Unknown shared collection."))?;
        let device = self.device;
        let (joined, mut known, dirty) = {
            let _ = self.shared_list();
            let all = self.collections();
            let o = all
                .open
                .get(&id_b)
                .ok_or_else(|| invalid("Unknown shared collection."))?;
            (o.joined.clone(), o.version, o.dirty)
        };
        let m = Mailbox::from_device(&joined.device)?;
        let mut changed = false;
        let mut conflicts = 0u32;
        let mut result = Err(invalid(
            "Other people kept saving at the same moment; try again in a minute.",
        ));
        for _ in 0..4 {
            let mut all = self.collections();
            let o = all
                .open
                .get_mut(&id_b)
                .ok_or_else(|| invalid("Unknown shared collection."))?;
            // Without a copy of its own, the first file read is the copy.
            let fetched = match m.get(if o.vault.is_some() { known } else { None }) {
                Ok(f) => f,
                Err(e) => {
                    let mut e = MobileError::from(e);
                    if let MobileError::Invalid { detail } = &mut e {
                        o.error = Some(detail.clone());
                    }
                    return Err(e);
                }
            };
            let (base, upload) = match fetched {
                Fetched::Unchanged => match known {
                    Some(v) if o.dirty || dirty || changed => (v, true),
                    Some(v) => {
                        result = Ok(SharedSync { changed, conflicts });
                        o.version = Some(v);
                        break;
                    }
                    None => return Err(invalid("The server answered without a version.")),
                },
                Fetched::Empty(v) => (v, o.vault.is_some()),
                Fetched::File(v, bytes) => {
                    let theirs = match open_copy(&bytes, &me, &o.joined) {
                        Ok(t) => t,
                        Err(msg) => {
                            o.error = Some(msg.clone());
                            return Err(invalid(msg));
                        }
                    };
                    let mut upload = o.dirty || dirty;
                    match &mut o.vault {
                        None => {
                            let mut t = theirs;
                            t.set_device(device);
                            o.vault = Some(t);
                            changed = true;
                        }
                        Some(v) => match v.merge(&mut OsRandom, &theirs, &ItemMerge) {
                            Ok(r) => {
                                changed |= r.changed();
                                conflicts += r.conflicts as u32;
                                upload |= r.changed() || r.other_behind;
                            }
                            Err(vault_core::Error::RetiredKey) => {}
                            Err(e) => {
                                o.error = Some(e.to_string());
                                return Err(e.into());
                            }
                        },
                    }
                    if let Some(v) = &o.vault {
                        // A merge never makes a list the owner did not sign
                        // valid, but check what will be written all the same.
                        if let Err(e) = v.collection_owned_by(&o.joined.owner) {
                            o.error = Some(e.to_string());
                            return Err(e.into());
                        }
                    }
                    o.error = None;
                    (v, upload)
                }
            };
            if !upload {
                o.version = Some(base);
                o.last_sync = Some(now());
                result = Ok(SharedSync { changed, conflicts });
                break;
            }
            let Some(v) = o.vault.as_mut() else { break };
            let file = v.to_bytes(&mut OsRandom)?;
            match m.put(base, &file)? {
                Saved::Saved(nv) => {
                    o.version = Some(nv);
                    o.dirty = false;
                    o.last_sync = Some(now());
                    result = Ok(SharedSync { changed, conflicts });
                    break;
                }
                Saved::Conflict(_) => known = None,
            }
        }
        result
    }

    /// Every item of a collection, sorted by title.
    pub fn shared_items(&self, id: String) -> R<Vec<ItemSummary>> {
        self.with_shared(&id, |_, v| Ok(VaultSession::items_in(v)))
    }

    /// One item of a collection in full.
    pub fn shared_item(&self, id: String, item: String) -> R<ItemDetail> {
        let item = item_id(&item)?;
        self.with_shared(&id, |_, v| {
            Ok(crate::detail(&item, &VaultSession::read(v, &item)?))
        })
    }

    /// Create (`item` = None) or update an item in a collection; returns its
    /// ID. Save [`Self::shared_bytes`] afterwards, then [`Self::shared_sync`].
    pub fn shared_save_item(&self, id: String, item: Option<String>, edit: ItemEdit) -> R<String> {
        self.with_shared(&id, |o, v| {
            let r = VaultSession::save_in(v, item, edit)?;
            o.dirty = true;
            Ok(r)
        })
    }

    /// Delete an item of a collection (to the trash, as for one's own).
    pub fn shared_delete_item(&self, id: String, item: String) -> R<()> {
        self.with_shared(&id, |o, v| {
            VaultSession::delete_in(v, item)?;
            o.dirty = true;
            Ok(())
        })
    }

    /// The item's current one-time code, if it has a seed.
    pub fn shared_totp(&self, id: String, item: String, now: u64) -> R<Option<TotpCode>> {
        let item = item_id(&item)?;
        self.with_shared(&id, |_, v| {
            let it = VaultSession::read(v, &item)?;
            it.totp.as_ref().map(|c| crate::code(c, now)).transpose()
        })
    }

    /// Move one of the person's own items into a collection. Save both
    /// files afterwards ([`Self::to_bytes`], [`Self::shared_bytes`]).
    pub fn shared_move_in(&self, id: String, item: String) -> R<()> {
        let iid = item_id(&item)?;
        let data = self.lock().get_item(&iid)?;
        // Only items move: a system record does not decode and stays put.
        vault_core::item::ItemData::from_bytes(&data)?;
        self.with_shared(&id, |o, v| {
            let new = v.new_item_id(&mut OsRandom)?;
            v.put_item(&mut OsRandom, &new, &data)?;
            o.dirty = true;
            Ok(())
        })?;
        self.lock().remove_item(&iid)?;
        Ok(())
    }

    /// Move an item of a collection into the person's own vault.
    pub fn shared_move_out(&self, id: String, item: String) -> R<()> {
        let iid = item_id(&item)?;
        let data = self.with_shared(&id, |_, v| Ok(v.get_item(&iid)?))?;
        vault_core::item::ItemData::from_bytes(&data)?;
        {
            let mut mine = self.lock();
            let new = mine.new_item_id(&mut OsRandom)?;
            mine.put_item(&mut OsRandom, &new, &data)?;
        }
        self.with_shared(&id, |o, v| {
            v.remove_item(&iid)?;
            o.dirty = true;
            Ok(())
        })
    }
}

#[cfg(test)]
pub(crate) type CardForTests = Card;

#[cfg(test)]
pub(crate) fn identity_setting_for_tests(seed: [u8; 32], name: &str) -> impl Serialize {
    IdentitySetting {
        seed,
        name: name.into(),
    }
}

#[cfg(test)]
impl VaultSession {
    /// List a collection in the own vault as joining would.
    pub(crate) fn list_for_tests(
        &self,
        id: [u8; 16],
        owner: [u8; 32],
        name: &str,
        device: CloudDevice,
    ) {
        let mut v = self.lock();
        let mut list = joined_of(&v);
        list.push(Joined {
            id,
            owner,
            name: name.into(),
            device,
        });
        set_joined(&mut v, &list).unwrap();
    }
}
