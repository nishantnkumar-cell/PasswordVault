# Cloud sync

Keep one vault on several devices through a small sync server that runs in
**your own free Cloudflare account**, or **on a computer of your own in
Docker**. For Cloudflare the vault program puts the server there itself
(`vault cloud setup`); nothing is hosted by the project, and nothing about
your server is in this repository or in the downloads.

The server only ever holds the encrypted vault file, the same file folder
sync puts in OneDrive or Dropbox ([sync.md](sync.md)). It never sees a
password, key or item. Folder sync keeps working and stays the default.

The step-by-step guides are [user guide, chapter 15](user-guide/15-cloud-sync.md)
(Cloudflare) and [chapter 16](user-guide/16-cloud-sync-docker.md) (Docker).
This page is how it works. Shared collections for family travel over the
same servers; see [sharing.md](sharing.md).

## Parts

| Part | Where | What it does |
| --- | --- | --- |
| Sync server | `server/sync/src/index.js`, a Cloudflare Worker with one Durable Object per mailbox | Keeps the file, a version number and each device's access token (only its SHA-256) |
| Docker image | `server/sync/Dockerfile`, `compose.yaml`, `crates/vault-sync-front` | The same `index.js` in workerd, Cloudflare's open-source Workers runtime, on 127.0.0.1 behind a post-quantum TLS front, with its own certificate authority |
| `vault-cloud` flows | `crates/vault-cloud/src/flows.rs` | Setup, link, join, devices, update and off, shared by `vault cloud` and the desktop app's Sync page |
| `vault-cloud` crate | `crates/vault-cloud` | Uploads the server to your account; talks to it; join links |
| `vault-sync` | `crates/vault-cloud/src/bin/vault-sync.rs` | Background helper: mirrors the mailbox to the `cloud` folder next to the vault file |
| `vaultd` | unchanged sync code | Keeps the vault in sync with `cloud/vault.svault`, exactly as with a cloud folder; keeps the settings in the vault |
| `vault cloud` | `crates/vault-cli/src/cloud.rs` | Setup, join links, devices, updates |
| Desktop app | `crates/vault-gui/src/app/cloud.rs` | The cloud card on the Sync page, and "With cloud sync" in the first-run join step |

`vaultd` still has no network access (its units allow only Unix sockets).
`vault-sync` is the only program that talks to the server, and it holds no
key: only the encrypted file and this device's token.

```
 your devices                                    your Cloudflare account
 ┌───────────────────────────────┐                ┌──────────────────────┐
 │ vaultd ── vault.svault        │                │ Worker "vault-sync"  │
 │   │ (folder sync, 5 s)        │   HTTPS + WSS  │   Durable Object     │
 │   └─ cloud/vault.svault ◄────►│ vault-sync ◄──►│   per mailbox:       │
 │      cloud/device.conf        │                │   file, version,     │
 └───────────────────────────────┘                │   device tokens      │
                                                  └──────────────────────┘
```

## Setup: what `vault cloud setup` does

1. Asks for your Cloudflare **account ID** and an **API token** with one
   permission, *Account → Workers Scripts → Edit*, for that account only.
2. Reads the account's `workers.dev` subdomain.
3. Makes a random 256-bit **admin key** and uploads the server code built
   into this program as the Worker `vault-sync`, with the admin key as its
   secret `ADMIN_KEY` and a SQLite Durable Object class `Mailbox`. Then it
   turns on `https://vault-sync.<subdomain>.workers.dev`.
4. Creates this vault's mailbox (a random 128-bit id) with the admin key,
   and registers this device with a fresh random token.
5. Stores the **settings** in the vault (below) and gives `vaultd` this
   device's access (`cloud/device.conf`). `vaultd` writes the vault to
   `cloud/vault.svault`; `vault-sync` uploads it.

The API token is used only in steps 2 and 3, and kept only with
`--keep-token` (for `vault cloud update` without pasting it again). It is
never sent to the sync server and never put in a join link.

`vault cloud setup --server URL` uses a server you deployed yourself
(`npx wrangler deploy` in `server/sync`, then `npx wrangler secret put
ADMIN_KEY`) and asks for its admin key instead of a token. Add
`--fingerprint FP` for a server with its own certificate (Docker, below).

## A server on your own computer (Docker)

`docker compose up -d --build` in `server/sync` builds an image, from the
repository root, with the `workerd` binary (npm package `workerd`, pinned in
`server/sync/docker/package-lock.json`), the same `src/index.js`, and
`vault-sync-front` (`crates/vault-sync-front`), its only other program.

`vault-sync-front` is the container's entry point. On every start it gets
the volume ready (below), writes workerd's configuration (Durable Object
storage `localDisk` with SQLite in `/data/mailboxes`, and one plain HTTP
socket on **127.0.0.1:8080 inside the container**), starts workerd, and
serves `0.0.0.0:8443` itself:

- **TLS 1.3 with X25519MLKEM768 only**, from the same `vault-pqtls` crate the
  clients use, so a classical or TLS 1.2 client is refused. workerd's own TLS
  (BoringSSL) has no setting for the key exchange and does not offer the
  hybrid as a server, which is why it no longer terminates TLS.
- HTTP/1.1 is passed to workerd, and WebSocket upgrades (live updates)
  are passed through both ways.
- The same bounds as vault-server: 512 connections, 64 per address (an IPv6
  address counts by its /64), 20 s for the handshake and for each request's
  headers, 2 minutes idle and for a whole request, request bodies of at most
  4 MiB plus 64 KiB (the server's own limit answers just over 4 MiB). When
  full, the oldest connection that has not been trusted makes room. Only
  the server decides trust: it marks its answer with `x-vault-authenticated`
  when it accepted the device token, admin key or join ticket, and the
  front strips that mark before passing the answer on. A made-up
  Authorization header earns nothing. A live-update socket keeps its
  connection's place while it is open, so it counts against both caps, and
  one device token may have at most 4 open and 16 connections in all, so
  one device's token cannot fill the places that are never evicted.
  The front also tells workerd (which speaks plain HTTP to it) that the
  request came in over https, with workerd's `forwardedProtoHeader`,
  replacing any such header from the client; the worker refuses plain http
  for hosts other than localhost.
  A live-update socket with no traffic for 5 minutes is closed (devices ping
  every 50 s).
- It stops workerd and exits on `docker compose stop`, and exits if workerd
  stops, so Docker restarts both.

The image: base images pinned by digest; the final stage is `scratch` with
the two programs, the C libraries they load, and `index.js`, so there is no
shell or package manager. It runs as user 10001 (as before, so old volumes
keep working); `compose.yaml` makes the root file system read-only, drops
every capability and sets `no-new-privileges`. `docker compose exec
vault-sync show` runs the same program under the name `show`.

Certificates, all in the volume (made with rcgen; keys from the old
OpenSSL entrypoint are read as they are, so an updated image keeps the
fingerprint):

- On first start, an own **certificate authority** (EC P-256, 20 years,
  `pathlen:0`) in `/data/tls/ca.pem`, and a random admin key in
  `/data/admin-key` (or `ADMIN_KEY` from the environment).
- A server certificate (`serverAuth`, 10 years) signed by it, for
  `localhost`, `127.0.0.1` and every name and address in `SYNC_HOSTS`. When
  `SYNC_HOSTS` changes the server certificate is made again and the
  authority stays, so joined devices keep trusting it.
- The **fingerprint** is the base64url SHA-256 of the authority's DER
  (43 characters). `docker compose exec vault-sync show` prints it with the
  address and admin key; the log shows everything but the admin key.

The server answers `GET /ca.pem?fp=<fingerprint>` with the authority's
certificate (the `CA_PEM` binding; 404 on Cloudflare, and to anyone who does
not already have the fingerprint). A device setting up or joining fetches
it **without** checking TLS, then compares its fingerprint with the one the
user typed or the join link carries, and refuses on a mismatch. From then
on every request and the WebSocket trust only that authority (rustls with
the one root, no web roots). The certificate is kept in the vault settings
(`ca_cert`) and in `cloud/device.conf`, so the fetch happens once per device.

Join links for such a server get a fourth part:

```
https://192.168.1.20:8443/join#v1.<mailbox>.<ticket>.<fingerprint>
```

`vault cloud update` refuses for a server it did not deploy; for Docker the
update is `git pull` and `docker compose up -d --build`. The CI job
`sync-server` builds the image and runs it read-only without capabilities;
checks that a hybrid-only client (the vault's own settings) gets in, saves
and receives a live update; that classical, TLS 1.2 and plain HTTP clients
are refused and workerd's port is not reachable; that the fingerprint stays
across a restart; and that a volume made by the old OpenSSL entrypoint
keeps its fingerprint.

## TLS: post-quantum only

Every connection `vault-cloud` makes goes through one set of TLS settings,
`crates/vault-cloud/src/tls.rs`: the Cloudflare API during setup and
updates, the server's HTTPS calls, the live-update WebSocket, and the
`/ca.pem` download from an own server. The phone apps use the same code
through `vault-mobile`, so iPhone, iPad and Android are the same.

- **TLS 1.3 only.** rustls is built without its TLS 1.2 code, and the
  crypto provider (aws-lc-rs) has only TLS 1.3 cipher suites. ureq is built
  without TLS features of its own (its rustls feature always compiles TLS 1.2
  in); `tls.rs` hands it our rustls client through ureq's transport API.
- **X25519MLKEM768 only.** The hybrid of X25519 and ML-KEM-768 is the one key
  exchange group offered. There is no classical fallback: a recording of
  the traffic stays closed unless both are broken.
- A server that cannot do this fails with *this server does not support
  post-quantum encryption*, never with a weaker connection. Cloudflare's
  edge (`api.cloudflare.com`, `workers.dev`) has it; the ignored test
  `cloudflare_speaks_post_quantum_tls` checks it
  (`cargo test -p vault-cloud --lib cloudflare_speaks -- --ignored`).
  Every [vault-server](https://github.com/nishantnkumar-cell/vault-server)
  version has it (hybrid first). The **Docker server has it only from this
  change** (its new TLS front, above): Docker images built before it are
  refused, so **rebuild the Docker server before updating the devices**.
  vault-server's next release offers nothing but the hybrid and so refuses
  vault versions from before this change; update the devices before that
  one.
- Certificates are not post-quantum yet: Cloudflare's are web ones (ECDSA or
  RSA), an own server's authority is EC P-256. They only prove who the
  server is at connection time, so a recording cannot be opened with them
  later.

## Settings in the vault

The settings live in the vault's encrypted body as the setting
`cloud-sync` (format.md 5.2), so every device gets them through the merge
and they are in every backup:

| Field | Meaning |
| --- | --- |
| `server` | `https://vault-sync.<subdomain>.workers.dev` |
| `mailbox` | 32 hex characters |
| `account_id`, `worker` | Where the server runs (empty for a hand-deployed server) |
| `admin_key` | Creates mailboxes on your server |
| `api_token` | Only with `--keep-token` |
| `ca_cert` | The server's own certificate authority (PEM), for a server with its own certificate |

Each device's own token is **not** synced. `vaultd` keeps it in
`cloud/device.conf` (mode 0600) next to the vault file, so a lost device can
be removed on its own. That file gives access to the encrypted file only,
as the vault file on the same disk already does.

## Adding a device

`vault cloud link` asks the server for a **one-time ticket**, valid 10
minutes, and shows it as a link and QR code:

```
https://vault-sync.example-name.workers.dev/join#v1.<mailbox>.<ticket>
```

The part after `#` never leaves a browser, so opening the link in one by
mistake shows a help page and leaks nothing. `vault cloud join LINK` on the
new device picks its own random token, trades the ticket for a device id,
downloads the file and hands both to `vaultd`, which joins the vault from it
as folder sync does. You then unlock with the master password.

`vault cloud devices` lists devices; `vault cloud remove ID` deletes one's
token on the server and closes its connection.

The desktop app does the same from the Sync page: **Add a device** shows the
link and its QR code, **Devices** lists them with **Remove**, and the
first-run wizard's join step takes a link under **With cloud sync**.

## Server API

Anyone without valid credentials gets the same answer to every request: an
empty `404`, whether the path exists or not. It names no software, version or
vault. (Over the network an own server still shows its TLS certificate, with
the host names it was made for.)

Tokens are base64url, 256 bits; `Authorization: Bearer <token>` is a device
token unless said otherwise. Every answer has `Cache-Control: no-store`.

| Call | Does |
| --- | --- |
| `GET /` | With `X-Admin-Key` only: `{"service":"secret-vault-sync","api":1,"revision":N}` |
| `GET /ca.pem?fp=<fingerprint>` | The server's own certificate authority, to someone who has its fingerprint; 404 on Cloudflare |
| `POST /v1/m/<id>` | Create an empty mailbox. Needs `X-Admin-Key`; the bearer token becomes the first device's; `X-Device-Name` |
| `GET /v1/m/<id>` | The file, `ETag: "<version>"`; 204 while empty; 304 for `If-None-Match` |
| `PUT /v1/m/<id>` | Save. `If-Match: "<version>"` required (428), 412 with the current ETag when another device saved first |
| `DELETE /v1/m/<id>` | Delete the mailbox, its file and every device |
| `POST /v1/m/<id>/tickets` | One-time join ticket, 10 minutes |
| `POST /v1/m/<id>/join` | `X-Ticket`; the bearer token is the new device's |
| `GET /v1/m/<id>/devices`, `DELETE /v1/m/<id>/devices/<dev>` | List, remove |
| `GET /v1/m/<id>/watch` | WebSocket; `{"version":n}` on connect and after every save; `ping` → `pong` |

A wrong token and an unknown mailbox get the same 401. Limits: 4 MiB per
file, 60 saves a minute, 32 devices, 32 open watchers, 5 unused tickets per
mailbox. Requests to one mailbox run one at a time inside its Durable
Object, so the version check and the write cannot interleave.

## How `vault-sync` keeps the two sides equal

- It watches the mailbox over the WebSocket (pinging every 50 s, which the
  server answers without waking up) and also asks every 15 minutes, or every
  30 seconds when the WebSocket cannot connect.
- Every second it checks whether `vaultd` wrote `cloud/vault.svault`. If so
  it saves the file on top of the version it last saw.
- **Another device saved first** (412): it downloads that version into
  `cloud/vault.svault`. `vaultd` merges it with this device's edits within
  5 seconds (the normal merge, format.md 5.1) and writes the copy again,
  which `vault-sync` then saves. Nothing is lost; two devices editing the
  same item get the usual "(conflict)" copy.
- A change from the server is written to the copy atomically, under a
  temporary name `vaultd` ignores.

A change on one device reaches another unlocked device in about 5 to 10
seconds, mostly `vaultd`'s own folder check.

`vault-sync` writes how it is doing to `cloud/helper.status` (when it last
reached the server, whether the WebSocket is open, the last error) when
that changes and at least every 60 seconds. `vaultd` returns it with the
cloud settings, so `vault cloud` and the Sync page can say whether the
helper is running, stopped, or not started yet.

## Cost

On Cloudflare, everything fits the Workers Free plan: about 100,000 requests a day and 5 GB
of Durable Object storage. One device uses a few hundred requests a day
(each save, each change notice, a check every 15 minutes). No card is
needed. A Docker server costs only the electricity of the computer it
runs on.

## Updating the server

`vault cloud status` compares the server's `revision` with the copy built
into this program (revision 2 added `/ca.pem`; revision 3 marks answers
to accepted credentials with `x-vault-authenticated`, for the Docker
front; revision 4 tells strangers nothing). Before updating a server to
revision 4, update the apps on **every** device: an older app cannot join it.
`vault cloud update` uploads the newer code to Cloudflare with the same admin key; mailboxes and
devices stay. A Docker server is updated by rebuilding the image.

## Platform differences

| | Linux | Windows | macOS | iPhone, iPad, Android |
| --- | --- | --- | --- | --- |
| `vault cloud` commands | Yes | Yes | Yes | n/a |
| Join with a link | Yes | Yes | Yes | Yes, in the app, no helper ([mobile.md](mobile.md#cloud-sync-phones)) |
| Desktop app Sync page | Yes | Yes | Yes | n/a |
| Docker server | Docker Engine or Docker Desktop | Docker Desktop (WSL 2) | Docker Desktop | n/a |
| `vault-sync` helper | In the `.deb` and `.tar.gz`; systemd user unit `vault-sync.service`, or `vault-sync@you` next to the system service | In the installer; `vaultw.exe` starts it with vaultd at sign-in (log `%LOCALAPPDATA%\vault\state\vault-sync.log`) | In the `.pkg` and the `.tar.gz` (`install.sh`); launch agent `dev.passwordvault.vault-sync` at sign-in (log `~/Library/Logs/vault-sync.log`) | n/a |

### macOS

The helper runs as a launch agent, `dev.passwordvault.vault-sync`
(`contrib/macos/dev.passwordvault.vault-sync.plist`), restarted if it exits
with an error and not started in a login that has no desktop session
(`LimitLoadToSessionType` Aqua).

- The `.pkg` puts the agent in `/Library/LaunchAgents`, so every account that
  signs in runs its own helper, from
  `/Applications/Secret Vault.app/Contents/MacOS/vault-sync`, logging to
  `~/Library/Logs/vault-sync.log` (the `~/` is resolved per account).
- `install.sh` (from the `.tar.gz`) puts it in `~/Library/LaunchAgents` for
  one account, pointing into `~/Applications/Secret Vault.app`.
- Restart it with `launchctl kickstart -k gui/$(id -u)/dev.passwordvault.vault-sync`;
  stop it until the next sign-in with
  `launchctl bootout gui/$(id -u)/dev.passwordvault.vault-sync`.
- The device's access token is **not** in the Keychain. As on Linux it is
  the file `cloud/device.conf` (mode 0600) next to the vault file, in
  `~/.local/share/vault/cloud/`, written by `vaultd`; the helper reads it
  and never holds a key. The agent disables core dumps for it.
- Until cloud sync is set up or joined the helper only waits and does not use
  the network, so it is safe to leave running.

### Windows

`vault-sync.exe` is installed next to `vaultd.exe`. `vaultw.exe`, which the
installer's sign-in task runs, starts it together with `vaultd` (hidden, log in
`%LOCALAPPDATA%\vault\state\vault-sync.log`); the installer stops it before an
upgrade. The device file is `%LOCALAPPDATA%\vault\cloud\device.conf`.

## Limits

- Merging happens on unlocked devices only, as with folder sync.
- A Docker server is reachable where its address is: usually only the home
  network, or through a VPN.
- The server sees when devices sync, from which addresses, and the padded
  file size.
- The server cannot read or change the vault, but it (or someone with your
  Cloudflare account, or the computer that runs Docker) can withhold or delay copies, and delete them. Each
  device keeps its own file, so nothing is lost locally.
- Family sharing is not part of this; it is planned as shared collections
  with their own keys.
