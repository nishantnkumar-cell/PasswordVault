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
        match (&i.settings, &i.device) {
            (None, _) => {
                // Nothing to remove; vaultd's report says what that means.
                own_removed = true;
                server.push(
                    "cloud sync is off: there is no server access to remove (with folder sync,                      the device can read the folder's copies if it can still reach the folder)"
                        .into(),
                );
            }
            (Some(_), None) => server.push(
                "this device has no cloud sync access, so it cannot remove the other's;                  run the revoke on a device that syncs through the server"
                    .into(),
            ),
            (Some(_), Some(mine)) => match remove_own(mine, target, &plan.keep_cloud) {
                Ok(gone) => {
                    own_removed = true;
                    server.push(format!(
                        "{} can no longer read or save the vault on the server",
                        plan.name
                    ));
                    if gone > 1 {
                        server.push(format!(
                            "{gone} server accesses were removed: every one that no device                              still trusted claims (a device on an older version may need                              to join again)"
                        ));
                    }
                }
                Err(e) => server.push(format!("server access not yet removed: {e}")),
            },
        }
    }
    let mut replaced = Vec::new();
    for c in &plan.collections {
        progress(&format!("Replacing your access to {}...", c.name));
        match replace_access(call, device, &plan.ticket, c) {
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
            ticket: plan.ticket,
            own_removed,
            stored: Vec::new(),
            replaced,
            admin_replaced: false,
        },
    )?;

    // Steps 4 to 11.
    progress("Rotating the vault key...");
    let mut report = match ask(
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
    // The revoke stays in progress until it is replaced.
    if i.settings.is_some() && !plan.admin_replaced {
        progress("Replacing the server's admin key...");
        match rotate_admin_key(call, token) {
            Ok(()) => {
                server.push("the server's admin key was replaced".into());
                ask(
                    call,
                    Request::DeviceRevokeServer {
                        device,
                        ticket: plan.ticket,
                        own_removed: false,
                        stored: Vec::new(),
                        replaced: Vec::new(),
                        admin_replaced: true,
                    },
                )?;
                report
                    .not_done
                    .retain(|l| !l.starts_with("the server's admin key"));
                if report.unfinished
                    && let Ok(Response::Devices(list)) = ask(call, Request::Devices)
                {
                    report.unfinished = list
                        .iter()
                        .any(|d| d.id == device && d.revoke_note.is_some());
                    if !report.unfinished {
                        report
                            .not_done
                            .retain(|l| !l.starts_with("the revoke is not finished"));
                    }
                }
            }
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

/// Remove from the vault's own mailbox the target's access (`target`, when
/// known) and every access that no device in `keep` claims: the target held
/// the vault and may have made more. Returns how many were removed.
fn remove_own(mine: &CloudDevice, target: Option<&str>, keep: &[String]) -> Result<usize> {
    let m = Mailbox::from_device(mine)?;
    let gone = own_to_remove(&m.devices()?, &mine.device, target, keep);
    for id in &gone {
        m.remove_device(id)?;
    }
    Ok(gone.len())
}

/// The accesses [`remove_own`] removes.
fn own_to_remove(
    list: &[crate::DeviceInfo],
    mine: &str,
    target: Option<&str>,
    keep: &[String],
) -> Vec<String> {
    list.iter()
        .filter(|d| !d.id.eq_ignore_ascii_case(mine))
        .filter(|d| {
            target.is_some_and(|t| d.id.eq_ignore_ascii_case(t))
                || !keep.iter().any(|k| k.eq_ignore_ascii_case(&d.id))
        })
        .map(|d| d.id.to_ascii_lowercase())
        .collect()
}

/// Register a fresh access to collection `c`'s mailbox for this person,
/// store it in the vault, then delete the old ones: every other access with
/// this person's name, and for an owned collection every access that is not
/// a current member's.
fn replace_access(
    call: &mut Call<'_>,
    device: u64,
    ticket: &[u8; 32],
    c: &RevokeAccess,
) -> Result<()> {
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
            ticket: *ticket,
            own_removed: false,
            stored: vec![(c.id, new.clone())],
            replaced: Vec::new(),
            admin_replaced: false,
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

    /// Review finding 7: on the vault's own mailbox, the target and every
    /// access no trusted device claims go (the target may have minted
    /// more); this device's and claimed ones stay.
    #[test]
    fn own_mailbox_accesses_no_device_claims_are_removed() {
        let list = [
            dev("aaaaaaaaaaaaaaaa", "laptop"),
            dev("bbbbbbbbbbbbbbbb", "phone"),
            dev("cccccccccccccccc", "lost"),
            dev("dddddddddddddddd", "minted"),
        ];
        let keep = vec!["BBBBBBBBBBBBBBBB".to_owned(), "cccccccccccccccc".to_owned()];
        assert_eq!(
            own_to_remove(&list, "aaaaaaaaaaaaaaaa", Some("cccccccccccccccc"), &keep),
            ["cccccccccccccccc", "dddddddddddddddd"]
        );
        assert_eq!(
            own_to_remove(&list, "aaaaaaaaaaaaaaaa", None, &keep),
            ["cccccccccccccccc", "dddddddddddddddd"][1..]
        );
    }
}
