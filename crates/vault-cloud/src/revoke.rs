//! Revoke a device (docs/design/device-management.md 4.2) for `vault devices
//! revoke` and the desktop app: `vaultd` does the records and the keys, this
//! does the server part in between (step 3) and the admin key (step 9).

use vault_ipc::{CloudDevice, Request, Response, RevokeAccess, RevokeReport, SlotId, UnlockMethod};

use crate::flows::{Call, info};
use crate::{Cloudflare, JoinLink, Mailbox, OwnCa, Result, Server, err};

fn ask(call: &mut Call<'_>, r: Request) -> Result<Response> {
    match call(r)? {
        Response::Error(m) => Err(err(m)),
        other => Ok(other),
    }
}

/// What a revoke did.
pub struct Outcome {
    /// The device's name.
    pub name: String,
    /// The revoke became a dispute record: nothing else happened.
    pub disputed: bool,
    /// What `vaultd` did (steps 4 to 11), unless disputed.
    pub report: Option<RevokeReport>,
    /// What happened on the server, one line each.
    pub server: Vec<String>,
}

/// Revoke `device`. `keep` makes the credentials of the slots to keep (they
/// are sent twice: to authenticate before anything changes, and again for
/// the key rotation). `server_id` is the device's id on the vault's own
/// mailbox when its registry record does not name one (an older record).
/// `token`: a Cloudflare API token for replacing the admin key when none is
/// kept in the vault.
pub fn device_revoke(
    call: &mut Call<'_>,
    device: u64,
    reason: u8,
    keep: &dyn Fn() -> Vec<(SlotId, UnlockMethod)>,
    server_id: Option<&str>,
    token: Option<vault_ipc::Secret>,
    progress: &dyn Fn(&str),
) -> Result<Outcome> {
    let plan = match ask(
        call,
        Request::DeviceRevoke {
            device,
            keep: keep(),
            reason,
        },
    )? {
        Response::RevokePlan(p) => p,
        _ => return Err(err("unexpected answer from vaultd")),
    };
    let mut server = Vec::new();
    if plan.disputed {
        return Ok(Outcome {
            name: plan.name,
            disputed: true,
            report: None,
            server,
        });
    }

    // Step 3: the device's own access first, then this person's access to
    // every shared collection (the device knows it: one per person).
    progress("Removing its server access...");
    let i = info(call)?;
    let mut own_removed = plan.own_removed;
    if !own_removed {
        let target = plan.cloud_device.as_deref().or(server_id);
        match (&i.settings, &i.device, target) {
            (None, _, _) => {
                own_removed = true;
                server.push("cloud sync is off: no server access to remove".into());
            }
            (Some(_), None, _) => server.push(
                "this device has no cloud sync access, so it cannot remove the other's; \
                 run the revoke on a device that syncs through the server"
                    .into(),
            ),
            (Some(_), Some(_), None) => server.push(format!(
                "the server's id for {} is not known (its registry entry is from an older \
                 version): find it with `vault cloud devices` and run the revoke again with \
                 --server-id ID",
                plan.name
            )),
            (Some(_), Some(mine), Some(id)) if mine.device.eq_ignore_ascii_case(id) => server.push(
                "the id given for the device is this device's own; nothing was removed".into(),
            ),
            (Some(_), Some(mine), Some(id)) => match remove_own(mine, id) {
                Ok(()) => {
                    own_removed = true;
                    server.push(format!(
                        "{} can no longer read or save the vault on the server",
                        plan.name
                    ));
                }
                Err(e) => server.push(format!("server access not yet removed: {e}")),
            },
        }
    }
    let mut replaced = Vec::new();
    for c in &plan.collections {
        progress(&format!("Replacing your access to {}...", c.name));
        match replace_access(call, device, c) {
            Ok(()) => {
                replaced.push(c.id);
                server.push(format!("shared collection {}: access replaced", c.name));
            }
            Err(e) => server.push(format!(
                "shared collection {}: access not yet replaced: {e}",
                c.name
            )),
        }
    }
    ask(
        call,
        Request::DeviceRevokeServer {
            device,
            own_removed,
            stored: Vec::new(),
            replaced,
        },
    )?;

    // Steps 4 to 11.
    progress("Rotating the vault key...");
    let report = match ask(
        call,
        Request::DeviceRevokeFinish {
            device,
            keep: keep(),
        },
    )? {
        Response::DeviceRevoked(r) => r,
        _ => return Err(err("unexpected answer from vaultd")),
    };

    // Step 9: the revoked device had the vault, so it knows the admin key.
    if i.settings.is_some() {
        progress("Replacing the server's admin key...");
        match rotate_admin_key(call, token) {
            Ok(()) => server.push("the server's admin key was replaced".into()),
            Err(e) => server.push(format!("the server's admin key was not replaced: {e}")),
        }
    }
    Ok(Outcome {
        name: plan.name,
        disputed: false,
        report: Some(report),
        server,
    })
}

/// Remove device `id` from the vault's own mailbox; done already if the
/// server no longer lists it.
fn remove_own(mine: &CloudDevice, id: &str) -> Result<()> {
    let m = Mailbox::from_device(mine)?;
    if m.devices()?.iter().any(|d| d.id.eq_ignore_ascii_case(id)) {
        m.remove_device(&id.to_ascii_lowercase())?;
    }
    Ok(())
}

/// Register a fresh access to collection `c`'s mailbox for this person,
/// store it in the vault, then delete the old ones: every other access with
/// this person's name, and for an owned collection every access that is not
/// a current member's.
fn replace_access(call: &mut Call<'_>, device: u64, c: &RevokeAccess) -> Result<()> {
    let old = Mailbox::from_device(&c.access)?;
    let t = old.ticket()?;
    let link = JoinLink {
        server: c.access.server.clone(),
        mailbox: c.access.mailbox.clone(),
        ticket: t.ticket,
        fingerprint: c
            .access
            .ca_cert
            .as_deref()
            .and_then(|p| OwnCa::from_pem(p).ok())
            .map(|ca| ca.fingerprint()),
        shared: true,
    };
    let token = crate::random_token()?;
    let id = Server::with_ca(&c.access.server, c.access.ca_cert.as_deref())?.join(
        &link,
        &token,
        &c.access_name,
    )?;
    let new = CloudDevice {
        server: c.access.server.clone(),
        mailbox: c.access.mailbox.clone(),
        device: id,
        token,
        ca_cert: c.access.ca_cert.clone(),
    };
    // Kept before anything is deleted, so a failure below never leaves the
    // person without access.
    ask(
        call,
        Request::DeviceRevokeServer {
            device,
            own_removed: false,
            stored: vec![(c.id, new.clone())],
            replaced: Vec::new(),
        },
    )?;
    let m = Mailbox::from_device(&new)?;
    for d in to_remove(&m.devices()?, &new.device, c) {
        m.remove_device(&d)?;
    }
    Ok(())
}

/// The accesses to delete from a collection's mailbox once `new` is in
/// place.
fn to_remove(list: &[crate::DeviceInfo], new: &str, c: &RevokeAccess) -> Vec<String> {
    list.iter()
        .filter(|d| d.id != new)
        .filter(|d| d.name == c.access_name || (c.owner && !c.members.contains(&d.name)))
        .map(|d| d.id.clone())
        .collect()
}

/// Deploy the server again with a new admin key and keep it in the vault:
/// stored first, so that a failed upload can be undone, and the key in use
/// is never one the vault does not hold. Needs the Cloudflare API token kept
/// in the vault, or `token`.
pub fn rotate_admin_key(call: &mut Call<'_>, token: Option<vault_ipc::Secret>) -> Result<()> {
    let i = info(call)?;
    let s = crate::flows::settings(&i)?.clone();
    if s.account_id.is_empty() {
        return Err(err(
            "your server was set up by hand: set a new admin key on it (server/sync/README.md) \
             and set the server up again on this device",
        ));
    }
    let token = token.or_else(|| s.api_token.clone()).ok_or_else(|| {
        err("the Cloudflare API token is not kept in the vault: run `vault cloud admin-key --token TOKEN`")
    })?;
    let cf = Cloudflare::new(&s.account_id, &token)?;
    let mut new = s.clone();
    new.admin_key = crate::random_token()?;
    ask(
        call,
        Request::CloudSet {
            settings: Some(new.clone()),
        },
    )?;
    if let Err(e) = cf.deploy(&s.worker, &new.admin_key) {
        ask(call, Request::CloudSet { settings: Some(s) })?;
        return Err(e);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dev(id: &str, name: &str) -> crate::DeviceInfo {
        crate::DeviceInfo {
            id: id.into(),
            name: name.into(),
            created: 0,
            last_seen: 0,
            current: false,
        }
    }

    fn access(owner: bool) -> RevokeAccess {
        RevokeAccess {
            id: [1; 16],
            name: "Family".into(),
            owner,
            access: CloudDevice {
                server: "https://sync.example.com".into(),
                mailbox: "0".repeat(32),
                device: "a".repeat(16),
                token: zeroize::Zeroizing::new("t".repeat(43)),
                ca_cert: None,
            },
            access_name: "member-1111111111111111".into(),
            members: vec![
                "member-1111111111111111".into(),
                "member-2222222222222222".into(),
            ],
        }
    }

    /// Step 3: the old access and anything else made with this person's
    /// name goes; other members stay; in an owned collection, accesses that
    /// are no member's go too (the revoked device may have made some).
    #[test]
    fn which_accesses_are_removed() {
        let list = [
            dev("aaaaaaaaaaaaaaaa", "member-1111111111111111"),
            dev("bbbbbbbbbbbbbbbb", "member-1111111111111111"),
            dev("cccccccccccccccc", "member-2222222222222222"),
            dev("dddddddddddddddd", "laptop"),
            dev("eeeeeeeeeeeeeeee", "member-1111111111111111"),
        ];
        assert_eq!(
            to_remove(&list, "eeeeeeeeeeeeeeee", &access(true)),
            ["aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb", "dddddddddddddddd"]
        );
        assert_eq!(
            to_remove(&list, "eeeeeeeeeeeeeeee", &access(false)),
            ["aaaaaaaaaaaaaaaa", "bbbbbbbbbbbbbbbb"]
        );
    }
}
