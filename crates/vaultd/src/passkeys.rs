//! The daemon's part in websites' passkeys (docs/passkeys.md): checking a
//! request, describing it to the user and, once allowed, making or using the
//! credential. `vault_core::passkey` does the cryptography.

use std::sync::Arc;

use sha2::{Digest, Sha256};
use vault_core::item::ItemData;
use vault_core::passkey::{self, ALG_ES256, Passkey};
use vault_core::{ItemId, OsRandom};
use vault_hw::Presence;
use vault_ipc::{ClientToken, PasskeyRefusal, Request, Response, UserVerification};

use crate::approve::{Approver, PasskeyAsk};

/// Limits on what a page may send.
const MAX_CHALLENGE: usize = 1024;
const MAX_NAME: usize = 256;
const MAX_LIST: usize = 64;
const MAX_CREDENTIAL_ID: usize = 1023;
/// Accounts one window can list.
const MAX_CHOICES: usize = 8;

/// A passkey already in the vault.
pub struct Saved {
    pub id: ItemId,
    pub account: String,
    pub key: Passkey,
}

enum Job {
    Create {
        user_handle: Vec<u8>,
        user_name: String,
        user_display_name: String,
    },
    AlreadySaved,
    SignIn {
        choices: Vec<ItemId>,
    },
}

/// A checked request waiting for the user's answer.
pub struct Pending {
    pub website: String,
    pub origin: String,
    /// What the window lists.
    pub accounts: Vec<String>,
    pub verification: UserVerification,
    pub approver: Option<Arc<dyn Approver>>,
    pub presence: Option<Arc<dyn Presence>>,
    /// The paired client's name, for the activity log.
    pub client: String,
    /// The paired client's token, so a sign-in can give it a re-auth grant
    /// (docs/design/item-reauth.md).
    pub token: Option<ClientToken>,
    challenge: Vec<u8>,
    job: Job,
}

/// What an allowed request leads to.
pub enum Outcome {
    /// Save this item, then send `response`.
    Store {
        item: Box<ItemData>,
        response: Box<Response>,
    },
    /// Sign with the passkey of item `id`.
    Sign {
        id: ItemId,
        client_data_json: Vec<u8>,
    },
}

fn within(list: &[Vec<u8>]) -> bool {
    list.len() <= MAX_LIST && list.iter().all(|i| i.len() <= MAX_CREDENTIAL_ID)
}

/// A name from a website, fit to store and show.
fn clean(name: &str) -> String {
    name.chars()
        .filter(|c| !c.is_control())
        .take(MAX_NAME)
        .collect::<String>()
        .trim()
        .to_owned()
}

/// Check `request` against the passkeys in the vault.
pub fn prepare(
    request: &Request,
    saved: Vec<Saved>,
) -> Result<Result<Pending, PasskeyRefusal>, String> {
    let (origin, rp_id, challenge, verification) = match request {
        Request::PasskeyCreate {
            origin,
            rp_id,
            challenge,
            verification,
            ..
        }
        | Request::PasskeyGet {
            origin,
            rp_id,
            challenge,
            verification,
            ..
        } => (origin, rp_id, challenge, *verification),
        _ => return Err("not a passkey request".into()),
    };
    if challenge.len() > MAX_CHALLENGE {
        return Err("the website sent too much data".into());
    }
    let website = passkey::relying_party(origin, rp_id.as_deref()).map_err(|e| e.to_string())?;
    let mine = saved.into_iter().filter(|s| s.key.rp_id == website);
    let (job, accounts) = match request {
        Request::PasskeyCreate {
            user_handle,
            user_name,
            user_display_name,
            algorithms,
            exclude,
            ..
        } => {
            if !within(exclude)
                || user_name.len() > 4 * MAX_NAME
                || user_display_name.len() > 4 * MAX_NAME
            {
                return Err("the website sent too much data".into());
            }
            if user_handle.is_empty() || user_handle.len() > passkey::MAX_USER_HANDLE_LEN {
                return Err(passkey::PasskeyError::BadUserHandle.to_string());
            }
            // An empty list means the website's defaults, which include ES256.
            if !algorithms.is_empty() && !algorithms.contains(&ALG_ES256) {
                return Ok(Err(PasskeyRefusal::Unsupported));
            }
            let user_name = clean(user_name);
            let shown = if user_name.is_empty() {
                clean(user_display_name)
            } else {
                user_name.clone()
            };
            let excluded = { mine }.any(|s| exclude.contains(&s.key.credential_id));
            let job = if excluded {
                Job::AlreadySaved
            } else {
                Job::Create {
                    user_handle: user_handle.clone(),
                    user_name,
                    user_display_name: clean(user_display_name),
                }
            };
            (job, vec![shown])
        }
        Request::PasskeyGet { allow, .. } => {
            if !within(allow) {
                return Err("the website sent too much data".into());
            }
            let (choices, accounts): (Vec<_>, Vec<_>) = mine
                .filter(|s| allow.is_empty() || allow.contains(&s.key.credential_id))
                .take(MAX_CHOICES)
                .map(|s| (s.id, s.account))
                .unzip();
            if choices.is_empty() {
                return Ok(Err(PasskeyRefusal::NoPasskey));
            }
            (Job::SignIn { choices }, accounts)
        }
        _ => return Err("not a passkey request".into()),
    };
    Ok(Ok(Pending {
        website,
        origin: origin.clone(),
        accounts,
        verification,
        approver: None,
        presence: None,
        client: String::new(),
        token: None,
        challenge: challenge.clone(),
        job,
    }))
}

impl Pending {
    /// Which window to show.
    pub fn ask(&self) -> PasskeyAsk {
        match self.job {
            Job::Create { .. } => PasskeyAsk::Create,
            Job::AlreadySaved => PasskeyAsk::AlreadySaved,
            Job::SignIn { .. } => PasskeyAsk::SignIn,
        }
    }

    /// Whether this came from a request to make a passkey.
    pub fn creates(&self) -> bool {
        !matches!(self.job, Job::SignIn { .. })
    }

    pub fn already_saved(&self) -> bool {
        matches!(self.job, Job::AlreadySaved)
    }

    /// Do what the user allowed, for account number `account`.
    pub fn finish(self, account: usize, verified: bool) -> Result<Outcome, String> {
        let create = matches!(self.job, Job::Create { .. });
        let client_data_json = passkey::client_data_json(create, &self.challenge, &self.origin)
            .map_err(|e| e.to_string())?;
        match self.job {
            Job::Create {
                user_handle,
                user_name,
                user_display_name,
            } => {
                let made = passkey::create(
                    &mut OsRandom,
                    &self.website,
                    &user_handle,
                    &user_display_name,
                    verified,
                )
                .map_err(|e| e.to_string())?;
                let response = Response::PasskeyMade {
                    credential_id: made.passkey.credential_id.clone(),
                    client_data_json,
                    authenticator_data: made.authenticator_data,
                    attestation_object: made.attestation_object,
                    public_key: made.public_key,
                    algorithm: ALG_ES256,
                };
                Ok(Outcome::Store {
                    item: Box::new(ItemData::for_passkey(made.passkey, &user_name)),
                    response: Box::new(response),
                })
            }
            Job::SignIn { choices } => Ok(Outcome::Sign {
                id: *choices.get(account).ok_or("no such account")?,
                client_data_json,
            }),
            Job::AlreadySaved => Err("a passkey is already saved".into()),
        }
    }
}

/// Sign `client_data_json` with `key`.
pub fn sign(key: &Passkey, client_data_json: Vec<u8>, verified: bool) -> Result<Response, String> {
    let hash: [u8; 32] = Sha256::digest(&client_data_json).into();
    let a = key.assert(&hash, verified).map_err(|e| e.to_string())?;
    Ok(Response::PasskeySigned {
        credential_id: key.credential_id.clone(),
        client_data_json,
        authenticator_data: a.authenticator_data,
        signature: a.signature,
        user_handle: key.user_handle.clone(),
    })
}
