# 10. Sync between devices

Keep one vault on your laptop, desktop and work machine by putting a copy
of it in a folder that a cloud service already syncs: OneDrive, Google
Drive, Dropbox, iCloud Drive, Syncthing or a network share. Each device
merges its changes with that copy, so an item added on one shows up on
the others.

The service only ever sees the encrypted vault file. You don't give
Secret Vault any account or password for it, and the service gets no key.

No cloud drive app on some of your computers (for example OneDrive or
Google Drive on Linux)? [Chapter 15](15-cloud-sync.md) syncs through a free
server in your own Cloudflare account instead, and [chapter
16](16-cloud-sync-docker.md) through a server on a computer of your own.

## Which way to sync?

Secret Vault has three ways to keep one vault on several devices. Pick one:

| Way | Choose it when | Chapter |
|---|---|---|
| **A. A folder** (this chapter) | You already use OneDrive, Google Drive, Dropbox or Syncthing on every device | this one |
| **B. Your own server** | You have an always-on computer at home that can run Docker | [16](16-cloud-sync-docker.md) |
| **C. Your Cloudflare account** | You have none of the above and don't mind a free Cloudflare account | [15](15-cloud-sync.md) |

Not sure? Type `vault sync` to see the options. For the short version, see the
[beginner's guide](00-beginners-guide.md#step-3-use-it-on-more-than-one-device-sync).

Use folder sync when:

- you want the same logins on a Windows desktop and a Linux laptop;
- you want an always up-to-date copy off the machine, as well as the
  backups in [chapter 8](08-troubleshooting.md#back-up-your-vault);
- you replace a computer and want the new one to pick up the vault
  without copying files by hand.

## Before you start

- Install the cloud service's own app on every device and let it finish
  syncing the folder. Secret Vault reads and writes ordinary files; the
  service does the uploading.
- Pick one path for the vault file inside that folder, for example:

  | System | Example path |
  |---|---|
  | Linux (Dropbox) | `~/Dropbox/vault.svault` |
  | Linux (Syncthing) | `~/Sync/vault.svault` |
  | Windows (OneDrive) | `C:\Users\Alex\OneDrive\vault.svault` |
  | Windows (Google Drive) | `G:\My Drive\vault.svault` |

  The folder can be at a different place on each device; only the file
  inside it must be the same.
- On Windows, set OneDrive or Google Drive to keep this file **always on
  this device** (right-click it, *Always keep on this device*). A file that
  is only downloaded on demand can make the first merge slow or fail until
  it arrives.

## Turn it on, on the first device

Unlock the vault, then either:

```sh
vault sync on ~/Dropbox/vault.svault
```

or in the desktop app choose **Sync** under *Tools* in the sidebar, type
the path in **File in the synced folder** (under **Or: folder sync**, below
the cloud sync card) and press **Turn on**.

![The Sync page with sync turned on](images/desktop-7-sync.png)

The page then shows a green **Sync is on**, the file, and when the vault
last synced, with **Sync now** and **Turn off**. If something goes wrong
(the folder is missing, say) the dot turns red and the problem is spelled
out under it. Items changed on two devices at once, and leftover copies
your sync app made, are listed in a **Needs a look** box below.

Secret Vault writes your vault to that file at once. The status box at the
top of the sidebar now says **Synced**.

## Join from another device

Do this on a device that has **no vault yet**, with `vaultd` running and
the folder already synced there:

```sh
vault sync on ~/Dropbox/vault.svault   # joins the vault in that file
vault pair --password                  # pair this program by unlocking
```

In the desktop app, the *No vault yet* screen has a **Join** section below
*Create*: type the path, press **Join**, then unlock with the master
password.

The joined device unlocks with the same methods as the first: the master
password, the recovery code and any security key, whichever device enrolled
it. A **TPM** method works only on the computer whose TPM created it, so add
a TPM method on each computer separately if you want one
([chapter 2](02-unlocking.md)).

## Every day

There is nothing to do. While a device is unlocked, Secret Vault checks the
synced file every few seconds and merges whatever changed, and it merges
again before every save. A locked device reads and writes nothing; it
catches up when you next unlock it.

- `vault sync` shows the file, when it last merged and any problem.
- `vault sync now` (or **Sync now** in the app) merges straight away, for
  example right after the cloud app says it finished downloading.
- `vault sync off` (or **Turn off**) stops syncing on this device. The file
  in the folder stays, and the other devices keep using it.

## Your devices

```sh
vault devices
vault devices rename "Work laptop"
```

Each computer (and, later, each phone) that unlocks the vault with this
version adds itself to a list kept inside the vault, so every device sees
the others: name, system, the day it was last unlocked, and a **safety code**
(six groups of four digits) for its device key. A device changes only its
own entry, signs it with its own post-quantum key, and updates "last seen"
at most once a day. An entry that was edited by anyone else stops being
listed. A device that has not been unlocked with this version yet is not in
the list. Because the list is kept in the vault file, versions before
0.2.0-beta.2 cannot open the file after that first unlock.

### Revoke a lost device

```sh
vault devices                      # find its id
vault slots                        # find the slots to keep
vault devices revoke 3f2a --keep PASSWORD-SLOT,RECOVERY-SLOT
```

Run it on another device you hold; a device cannot revoke itself. It needs
your password **and a second factor**: list in `--keep` your password slot
and a security key or phone passkey slot, a TPM slot with a PIN, or the
recovery slot (you type the code). With the password alone it is refused.
If whoever has the device may know your password, first add a new password
slot (`vault add-slot password`) and keep that one instead of the old one,
especially with folder sync: revoke cannot take a shared folder away from
the lost device, so with the old password it could still open new copies.

Revoking:

1. removes the device's access to the sync server, and replaces your access
   to each shared collection (the device knew it);
2. rotates the vault key and re-keys every item; slots you did not keep are
   removed (enrol them again);
3. gives every shared collection you own a new key;
4. gives the server a new admin key, when the Cloudflare API token is kept
   in the vault (otherwise run `vault cloud admin-key --token TOKEN`);
5. marks every item as exposed: `vault health` lists the logins until you
   change their passwords. Change one-time code seeds, passkeys, SSH and
   OpenPGP keys too.

A copy of the vault from the revoked device is refused from then on. If the
server cannot be reached, the keys still change and `vault devices` says
"server access not yet removed": run the same command again later. A device
whose entry is from an older version has no server id in it: find it with
`vault cloud devices` and add `--server-id ID`.

If the device you revoke has revoked yours first, nothing is rotated: both
are shown as **disputed** on every device. Settle it from a device you hold:

```sh
vault devices resolve 3f2a=revoke --keep PASSWORD-SLOT,RECOVERY-SLOT
vault devices revoke 3f2a --keep PASSWORD-SLOT,RECOVERY-SLOT   # then cut it off
```

`ID=keep` keeps a device instead; list several with commas. A device cannot
decide about itself. Once a device is revoked, records it writes later are
ignored, so it cannot undo the revoke by answering.

To give up a revoke that is not finished (its records stay):
`vault devices revoke 3f2a --abandon`. When you revoke a lost device and
keep your password slot, change your password afterwards: the device may
know it.

Not done yet: your sharing identity is not replaced (the revoked device
still knows it, so it can open shared collection copies it gets hold of; its
server access to them is gone), revoking with a safety-code check instead of
a second factor, and the revocation notice to other devices (they see it
when they sync). The desktop and phone apps do not have the button yet.

## When two devices change the same item

- If only one device changed it, that change wins.
- If both changed it before they saw each other's change, the more recent
  edit wins and the other is kept as a new item titled
  *... (conflict)*. Look at both, keep what you want and delete the other.
- If one device deleted an item that another device edited, the edit wins
  and the item stays.
- A deleted item stays deleted: an old copy of the file cannot bring it
  back.

**Cloud conflict copies.** If two devices save before the service syncs,
the service may keep both, as `vault (1).svault`, `vault-LAPTOP.svault` or
`vault (conflicted copy).svault`. Secret Vault merges those too and
`vault sync` lists them as safe to delete. It never deletes files in the
folder itself, so delete them yourself once listed.

## Removing an unlock method

`vault revoke` (chapter 2) gives the vault a new key. The other devices
can't open the synced file with their old key, so they say the file was
re-keyed on another device and stop writing to it. The next time you unlock
one of them, it takes the new key and the remaining unlock methods, and
merges its own changes in.

A copy in the folder that still uses a key you revoked is never merged:
the app says it is an old copy, because someone who kept an old file and a
factor you removed could have put it there. Delete that file from the
folder and your device writes the current vault again.

A device that is never unlocked again keeps the old key and old unlock
methods in its own file. Syncing can't reach a copy that stays offline,
so wipe or remove a lost device's vault file if you can.

## Differences between systems

| | Linux | Windows | macOS |
|---|---|---|---|
| Sync through a folder | Yes | Yes | Yes |
| Typical folders | Dropbox, Syncthing, Nextcloud, a network share | OneDrive, Google Drive, Dropbox | iCloud Drive, Dropbox, Google Drive, OneDrive |
| Notes | Paths may start with `~/` | Keep the file *always on this device* | Turn off **Optimise Mac Storage** for iCloud Drive (or keep the file downloaded), so the file is always on the Mac |

A vault synced between Linux and Windows works the same on both: the file
format is identical.

**Linux, if vaultd runs as a systemd service.** The service is allowed to
write only its own folders, so the synced file in `~/Dropbox` stays
read-only to it and the sync status shows an error. Allow the folder once:

```
systemctl --user edit vaultd
```

In the editor that opens, type these two lines (use your own folder), save,
then run `systemctl --user restart vaultd`:

```
[Service]
ReadWritePaths=%h/Dropbox
```

A `vaultd` you start from a terminal needs nothing. Windows and macOS need
nothing either.

## Things to know

- The cloud service sees when the file changes and its (padded) size, the
  same as for any copy of the vault file.
- Each save uploads the whole file. That is fine for thousands of items.
- Conflicts are decided by each device's clock. A device with a badly wrong
  clock can win a conflict it should lose; the other edit is still kept as
  a *(conflict)* copy.
- A vault saved by this version can't be opened by older builds of Secret
  Vault, because its file now records which device changed each item.
- Secret Vault reads only vault-sized files from the sync folder. It looks
  at the synced copy and at most 16 conflict copies next to it ("vault
  (1).svault", "vault (conflicted copy ...).svault"), and skips any copy
  larger than 64 MiB. If you have more than 16 conflict copies, let it
  merge them, delete the merged ones (they're listed under **Sync** in the
  desktop app), and the rest are picked up on the next check. If the
  synced copy itself is over 64 MiB, it isn't a vault file: sync stops
  with a message saying so until you replace it. All three systems behave
  the same.

For how the merge works inside, see [docs/sync.md](../sync.md).
