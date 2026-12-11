# 15. Cloud sync with your own Cloudflare account

Cloud sync keeps one vault on all your computers through a small sync
server that Secret Vault puts in **your own free Cloudflare account**. It
works like folder sync ([chapter 10](10-sync.md)) without a cloud drive app:
a change on one computer reaches the others within seconds, and there are
no "conflicted copy" files.

The server only ever stores the encrypted vault file. It never gets your
master password, your keys or your items, and nobody else runs it: it is in
your account, and only your vault can use it. It costs nothing on
Cloudflare's free plan.

Would you rather not use Cloudflare? The same server runs on a computer of
your own with Docker: see [chapter 16](16-cloud-sync-docker.md). Everything
after "Step 2" below works the same way for both.

Use cloud sync when:

- you want your logins on a Linux laptop, a Windows desktop and a Mac
  without installing OneDrive, Dropbox or Google Drive on each;
- you use Linux, where OneDrive and Google Drive have no official app;
- you want changes to show up on your other computers quickly.

You can still use folder sync instead. Use one or the other on a device,
not both.

> iPhones and iPads join cloud sync with the same link (see "Add an iPhone
> or iPad" below). Android phones join with the same link ([chapter 14](14-phone-apps.md#join-cloud-sync-with-a-link)).

## What you need

- A free Cloudflare account. No card is needed, and no domain or website.
- Secret Vault on each computer, with `vaultd` running.
- About ten minutes for the first computer, two for each other one.

## Before you start

Check these on the **first computer**. Each one stops the setup if it is
missed.

1. **Every device is up to date**, phones too. A vault with cloud sync set
   up cannot be opened by a version without cloud sync
   ([chapter 11](11-versions-and-upgrades.md)).
2. **The command line is paired and the vault unlocked.** The desktop app
   only needs the vault unlocked. For the commands:

   ```sh
   vault status               # shows "paired:" and "vault:"
   vault pair --password      # only if it says "paired: no"
   vault unlock               # only if it says "vault: locked"
   ```

3. **The vault does not use another sync server.** Run `vault cloud`:

   | It says | Do this |
   |---|---|
   | `cloud sync: off` | Go on to step 1 |
   | A `server:` line with your own server (for example [vault-server](https://github.com/nishantnkumar-cell/vault-server) or Docker) | Follow [Move from your own server](#move-from-your-own-server-to-cloudflare) first |
   | A `server:` line ending in `workers.dev` | Cloudflare is already set up: go to [step 3](#step-3-start-the-sync-helper) |

   If you use folder sync ([chapter 10](10-sync.md)), turn it off on this
   computer first: `vault sync off`.

You collect **two values** from Cloudflare and give them to Secret Vault:

| Value | What it looks like | Where it comes from |
|---|---|---|
| Account ID | 32 characters, digits and `a` to `f` | Step 1.3 |
| API token | A longer secret, shown only once | Step 1.4 |

You do not install anything from Cloudflare, create a Worker yourself, add a
domain or set up a tunnel: Secret Vault does the upload.

## The parts, in one picture

```
 Laptop                        your Cloudflare account          Desktop
 ┌──────────────┐              ┌──────────────────┐             ┌──────────────┐
 │ Secret Vault │──vault-sync──│ Worker            │──vault-sync─│ Secret Vault │
 │ (your vault) │   (helper)   │ "vault-sync":     │  (helper)   │ (same vault) │
 └──────────────┘              │ encrypted file +  │             └──────────────┘
                               │ device tokens     │
                               └──────────────────┘
```

`vault-sync` is a small helper program that runs in the background on each
computer and does the uploading and downloading. `vaultd` itself never goes
on the internet.

## Step 1: make the Cloudflare account and an API token

Do this once, in a web browser. The menu names below were checked against
Cloudflare's documentation in November 2026. Cloudflare changes its
dashboard from time to time; if a button has moved, look for the same words
nearby, or press **Ctrl+K** (**Cmd+K** on a Mac) to search the dashboard.

### 1.1 Sign up

1. Go to [dash.cloudflare.com/sign-up](https://dash.cloudflare.com/sign-up).
2. Enter an email address and a password, and click **Sign up**.
3. Open the email Cloudflare sends and click the link in it to confirm your
   address.
4. If Cloudflare asks what you want to do first ("add a domain", "build an
   app"…), skip it. You do not need a domain or a website.

### 1.2 Check your workers.dev name

Your sync server's address ends in your account's **workers.dev
subdomain**: `https://vault-sync.example-name.workers.dev`.

1. In the menu on the left, click **Workers & Pages** (it may be inside a
   **Compute** group).
2. Look for **Your subdomain**. If there is a name, you are done; **Change**
   next to it picks another. If Cloudflare asks you to choose one, type a
   short name and confirm. Anyone can see it, so do not use your own name or
   email address.
3. If Cloudflare offers a plan, keep **Free**.

### 1.3 Copy the account ID

Still on **Workers & Pages**, find the **Account Details** section and click
the copy button next to **Account ID**. (Or press **Ctrl+K**, type `Copy
account ID` and pick the result.) Paste it somewhere for step 2.

Do not take the **Zone ID** by mistake: that belongs to a domain.

### 1.4 Make an API token

The token lets Secret Vault upload the sync server to your account. Give it
exactly one permission.

1. Open
   [dash.cloudflare.com/profile/api-tokens](https://dash.cloudflare.com/profile/api-tokens)
   (the person icon at the top right, **My Profile**, then **API Tokens**).
2. Click **Create Token**.
3. Scroll past the templates to **Create Custom Token** and click **Get
   started**.
4. **Token name:** `secret-vault`.
5. Under **Permissions**, pick from the three boxes, left to right:

   | First box | Second box | Third box |
   |---|---|---|
   | **Account** | **Workers Scripts** | **Edit** |

6. Under **Account Resources**, pick **Include** and your account.
7. Leave everything else as it is (nothing about zones, IP addresses or an
   expiry date is needed).
8. Click **Continue to summary**, check it shows **Workers Scripts: Edit**,
   then **Create Token**.
9. Click **Copy**. **Cloudflare shows the token only once.** Go straight on to
   step 2. (You do not need the test command shown under it.)

The **Edit Cloudflare Workers** template also works, but it allows much more
than Secret Vault needs.

Treat the token like a password: whoever has it can change or delete your
Workers, your sync server among them (though not read your vault). Never
paste it in a chat or an email.

## Step 2: set up the first computer

Pick the desktop app or the command line; they do the same thing.

### In the desktop app

1. Unlock the vault and click **Sync** in the sidebar.
2. Under **Cloud sync is off**, pick **My Cloudflare account**.
3. Paste the **Account ID** and the **API token**.
4. Leave **Keep the token in the vault for server updates** off unless you
   want `Update the server` to work later without making a new token.
5. Check **This computer's name** (it shows in the device list) and click
   **Set up**.

![Setting up cloud sync with a Cloudflare account](images/desktop-cloud-cloudflare.png)

It takes up to a minute: Secret Vault checks your account, uploads its
server, waits for the new address to answer, and makes a mailbox for your
vault. Then the card says **Cloud sync is on**.

### With the command line

In a terminal, with the vault unlocked (see "Before you start"):

```sh
vault cloud setup
```

Paste the account ID and press Enter, then paste the token and press Enter.
**Nothing appears while you paste the token**; that is normal. Then:

```
Checking your Cloudflare account...
Uploading the sync server as the Worker "vault-sync"...
Waiting for https://vault-sync.example-name.workers.dev to answer (a new address can take a minute)...
Cloud sync is set up on https://vault-sync.example-name.workers.dev.
```

| Option | What it does |
|---|---|
| `--keep-token` | Keep the API token in the vault so `vault cloud update` does not ask for it. Without it, the token is forgotten after setup |
| `--worker NAME` | Use another Worker name than `vault-sync` |
| `--name NAME` | How this computer appears in the device list (default: its name) |
| `--account ID` | Give the account ID on the command line |

### What just happened

Secret Vault uploaded its sync server to your account as a Worker called
`vault-sync`, made a mailbox for your vault, and saved the server's address
and keys **inside your vault** (encrypted), so your other computers learn
them when they join.

If you did not keep the token, you can delete it now in the Cloudflare
dashboard (**My Profile**, **API Tokens**, the three dots, **Delete**). You
only need a new one to update the server later.

## Step 3: start the sync helper

The helper, `vault-sync`, must run on every computer that uses cloud sync.
Start it once; after that it starts by itself.

| Your computer | What to do |
|---|---|
| Linux, `vaultd` as your own user service (the default with `install.sh`) | `systemctl --user enable --now vault-sync` |
| Linux, the system service `vaultd@you` (the default with the `.deb`, the Arch package and `get.sh`) | `sudo systemctl enable --now vault-sync@$USER` |
| Windows | Nothing: the installer includes it, and `vaultw.exe` starts it with vaultd when you sign in (installers before this change do not have it: install the newest one, with the sign-in task ticked). If you built from source, put `vault-sync.exe` next to `vaultw.exe` and run `vaultw` |
| macOS | Nothing: the `.pkg` and `install.sh` install it, and a launch agent starts it when you sign in (after `0.2.0-beta.2`). Restart it with `launchctl kickstart -k gui/$(id -u)/dev.passwordvault.vault-sync` |

The Linux packages (`.deb`, Arch package, `.tar.gz` with `install.sh` or
`get.sh`) include the helper and its service files. If you built from
source on Linux, copy `contrib/systemd/vault-sync.service` to
`~/.config/systemd/user/`, fix its `ExecStart=` path, and run the command
above.

On a Mac its log is `~/Library/Logs/vault-sync.log`; on Windows,
`%LOCALAPPDATA%\vault\state\vault-sync.log`.

Check it: the **Sync** page shows **Sync helper: running; connected to the
server and listening for changes**, and `vault cloud` prints the same. On
Linux, `journalctl --user -u vault-sync` (or `sudo journalctl -u
vault-sync@$USER`) shows what the helper did.

![Cloud sync is on, with two devices](images/desktop-cloud-on.png)

## Step 4: add your other computers

### On the first computer: make a link

In the desktop app, click **Add a device** on the **Sync** page. It shows a
QR code and a link like
`https://vault-sync.example-name.workers.dev/join#v1.…`, with **Copy link**.
On the command line, `vault cloud link` prints the same.

![A one-time join link and its QR code](images/desktop-cloud-add-device.png)

The link works **once** and for **10 minutes**. It contains no password or
key, but it lets a device download the encrypted vault, so send it only to
yourself: copy it into a note to yourself, a password-protected chat with
yourself, or type it, not a public chat.

### On the new computer: join

Install Secret Vault and make sure `vaultd` is running.

**In the desktop app**, on a computer with no vault yet: on the welcome
screen click **I already use Secret Vault on another device**, paste the
link under **With cloud sync**, and click **Join with the link**. Then
unlock with your master password.

![Joining with a cloud sync link in the first-run setup](images/setup-join-cloud.png)

On a computer that is already unlocked (for example one that used folder
sync before), open **Sync**, pick **Join with a link from another device**,
paste the link and click **Join**.

**On the command line:**

```sh
vault cloud join 'https://vault-sync.example-name.workers.dev/join#v1.…'
vault pair --password        # only on a computer with no vault yet
vault unlock
```

Then start the sync helper there too (step 3). The vault, your items and
all unlock methods are now on both. A security key works on every computer;
a TPM unlock method only works on the computer that made it.

If the new computer already had a different vault, its copy is refused
(a vault only merges with itself): stop `vaultd`, move that vault file
aside ([chapter 8, "Where your files are"](08-troubleshooting.md#where-your-files-are)),
start `vaultd` again and join.

### Add a phone or tablet

The phone needs no helper program: the app talks to your sync server
itself.

1. On the computer, click **Add a device** on the **Sync** page (or run
   `vault cloud link`).
2. On the iPhone or iPad, open Secret Vault:
   - **No vault on it yet:** tap **Join with a Link from My Computer**.
   - **Already using the vault** (with folder sync): open **Settings**, and
     under **Cloud Sync** tap **Join with a Link from My Computer**.
3. Tap the QR code button and point the camera at the computer's screen, or
   paste the link, and tap **Join** (or **Turn On Cloud Sync**).
4. On a new phone, unlock with your master password.

![Joining cloud sync on an iPhone](images/ios-cloud-join.png)

The phone sends its changes to the server as you make them and gets the
others' changes when you open the app, come back to it, pull down on the
list, or tap **Sync Now** in **Settings > Cloud Sync**. It shows in
**Devices** on the computer like any other device, where **Remove** cuts it
off. **Stop Cloud Sync on This Device** in the phone's Settings does the
same from the phone; the vault stays on it.

With a server on your own computer ([chapter 16](16-cloud-sync-docker.md)),
the phone asks once to find devices on your local network: tap **Allow**.
Away from home it syncs again when it is back on your Wi-Fi (or through a
VPN to your home).

## Everyday use

There is nothing to do. Edit on any computer while it is unlocked; the
others pick the change up within seconds while they are unlocked, or at
their next unlock. Two computers editing the same item at the same time
keep both edits: the later one wins and the other is kept as a copy titled
"(conflict)", as with folder sync.

| In the app (Sync page) | Command | What it does |
|---|---|---|
| The card | `vault cloud` | Server, this device, the helper, last sync, and whether the server needs an update |
| **Devices** | `vault cloud devices` | Every device that joined, and when it was last seen |
| **Remove** next to a device | `vault cloud remove ID` | Cut off a lost or sold device (it keeps what it already had) |
| | `vault cloud update` | Upload the newer server that came with a Secret Vault update |
| | `vault cloud forget-token` | Stop keeping the Cloudflare API token in the vault |
| **Turn off on this computer** | `vault cloud off` | Stop cloud sync on this computer only |
| **Turn off everywhere…** | `vault cloud off --everywhere` | Delete the vault from the server and the settings from the vault |

### A device was lost or stolen

1. On another computer: **Sync**, **Devices**, **Remove** next to it (or
   `vault cloud devices`, then `vault cloud remove ID`). The lost device can
   no longer download or upload.
2. It still has its own copy of the vault, protected by your master
   password and unlock methods. If you think someone may get past them,
   change the master password and revoke its unlock methods
   ([chapter 2](02-unlocking.md)).

### Move from your own server to Cloudflare

A vault uses one sync server at a time. To leave your own server
(vault-server or Docker):

1. Unlock each device and let it finish syncing, with the old server still
   running.
2. On one computer: `vault cloud off --everywhere` (in the app, **Turn off
   everywhere…**). This deletes the server's copy of the vault and the old
   server's settings from the vault. Your items stay on the device. The old
   server must be running for this step.
3. Set Cloudflare up on that computer (steps 1 to 3 above) and start
   `vault-sync`.
4. On each other computer: `vault cloud off`, then join with a new link
   (step 4). On a phone: **Stop Cloud Sync on This Device**, then join with a
   new link.

Changes a device had not synced yet are merged in when it joins.

### Running your own server by hand

If you would rather deploy the server yourself (for example with your own
Cloudflare settings), run `npm ci`, `npx wrangler deploy` and
`npx wrangler secret put ADMIN_KEY` (any random value) in `server/sync` of
the source code, then `vault cloud setup --server https://your-address` (or
**A server on my own computer** in the app, with the fingerprint empty).
`vault cloud update` does not work for such a server; deploy again with
`wrangler` instead.

## What differs between systems

| | Linux | Windows | macOS |
|---|---|---|---|
| Desktop app Sync page and `vault cloud` | Yes | Yes | Yes |
| Background helper | In the packages; systemd service, starts with the computer or at sign-in | In the installer; `vaultw.exe` starts it at sign-in | In the `.pkg` and `install.sh`; launch agent at sign-in |
| iPhone and iPad | Join with the link, as above; no helper needed | | |
| Android | Join with the link, as above; no helper needed | | |

## Troubleshooting

| Message | What to do |
|---|---|
| `this client is not paired` | The command line has not been approved yet: `vault pair --password` |
| `the vault is locked` | `vault unlock`, or unlock it in the app |
| `cloud sync is already set up for this vault` | Run `vault cloud`. For a `workers.dev` server go to step 3; for another server see "Move from your own server to Cloudflare" |
| `the account ID is 32 characters` | You pasted something else, often the token. Copy **Account ID** again (step 1.3) |
| `your account has no workers.dev subdomain yet` | Open **Workers & Pages** in the dashboard once and pick one (step 1.2) |
| `Cloudflare said Authentication error` | Check the account ID and that the token has *Workers Scripts: Edit* for that account (step 1.4). Make a new token if you are not sure you copied all of it |
| `Cloudflare said` something about verifying your email | Click the link in Cloudflare's email (step 1.1), then run setup again |
| `the server did not come up` | A new address can take a few minutes. Wait, then run `vault cloud setup` again with the same account ID and token (if you deleted the token, make a new one) |
| `systemctl` says `vault-sync.service` does not exist | `systemctl --user daemon-reload`, or use the system service in the table in step 3 |
| `a Worker named vault-sync already exists and is not a Secret Vault server` | Use `--worker` with another name |
| `this join link was used already or has expired` | Make a new link; each link works once, for 10 minutes |
| `the server said 401 ... this device may have been removed` | The device was removed: get a new link and join again |
| `this server does not support post-quantum encryption` | Secret Vault connects only with TLS 1.3 and the post-quantum X25519MLKEM768 key exchange, so a recording of your sync can't be opened by a future quantum computer. Cloudflare and every vault-server version have it. Something between you and the server (a company proxy or a "secure web" filter) may be replacing the connection; try another network. For a server of your own, update it |
| **Sync helper: not started on this computer yet** or **not running** | Start it (step 3) |
| "merged here: not yet (unlock to sync)" | Unlock the vault; syncing happens only while it is unlocked |
| `vault cloud` shows "merged here: 2 s ago (with this computer's copy only ...)" | The vault was merged with the copy on this computer, but the helper cannot reach the server; its line above says why (for example a removed device: join again with a new link). The desktop app shows the same as **Last merged here** with the helper problem in red |
| Changes do not arrive | Check that the helper is running on both computers and the Sync page shows no problem |
| Linux: **could not write the synced copy: Permission denied**, with a file under `/home/<you>/.local/share/vault/cloud` | The vault moved from the per-user service to the system service `vaultd@you` (the `.deb` or Arch package does this) with a version before 0.2.0-beta.5, which left the cloud folder behind. Install the newer package: it moves the folder to `/var/lib/vault/<you>/cloud`, starts `vault-sync@<you>`, and vaultd switches to it. Or by hand, with the vault unlocked: `sudo cp -a ~/.local/share/vault/cloud /var/lib/vault/$USER/`, `sudo chown -R vault-$USER:vault-$USER /var/lib/vault/$USER/cloud`, `vault sync on /var/lib/vault/$USER/cloud/vault.svault`, `systemctl --user disable --now vault-sync`, `sudo systemctl enable --now vault-sync@$USER` |

How it works inside, and what the server can and cannot see:
[docs/cloud-sync.md](../cloud-sync.md).
