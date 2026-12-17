//! Wire protocol between `vaultd` and its clients: length-prefixed postcard
//! frames over a Unix socket or a Windows named pipe. One request, one
//! response, per frame pair.

#![deny(unsafe_code)]

pub mod local;

/// This build's version: the workspace version for a release, or with a
/// `-dev.<commit>` suffix for other builds, which CI sets through
/// `VAULT_VERSION` (docs/user-guide/11-versions-and-upgrades.md).
pub const VERSION: &str = match option_env!("VAULT_VERSION") {
    Some(v) => v,
    None => env!("CARGO_PKG_VERSION"),
};
pub mod harden;
#[cfg(windows)]
pub mod win;

use std::io::{self, Read, Write};

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use zeroize::Zeroizing;

pub use vault_core::item::{ItemData, ItemKind};
pub use vault_core::{ItemId, SlotId};

/// Largest frame accepted in either direction.
pub const MAX_FRAME: usize = 16 << 20;

/// Secret text that is zeroized when dropped.
pub type Secret = Zeroizing<String>;

/// Bytes that are zeroized when dropped.
pub type SecretBytes = Zeroizing<Vec<u8>>;

/// Token a paired client presents with each request.
pub type ClientToken = Zeroizing<[u8; 32]>;

/// What a client sends.
#[derive(Serialize, Deserialize)]
pub struct Envelope {
    /// Present for every request except `Status`, `Init` and `Pair`.
    pub token: Option<ClientToken>,
    /// The request.
    pub request: Request,
}

/// How to unlock (or prove a factor for pairing and revocation).
#[derive(Serialize, Deserialize)]
pub enum UnlockMethod {
    /// A password-only slot.
    Password { password: Secret },
    /// A password + FIDO2 slot. `pin` is required for slots with `require_uv`.
    Fido2 {
        password: Secret,
        pin: Option<Secret>,
    },
    /// A password + TPM slot. `pin` is the TPM object's authValue, if set.
    Tpm {
        password: Secret,
        pin: Option<Secret>,
    },
    /// The recovery slot.
    Recovery { code: Secret },
    /// Quick unlock: re-open a vault this daemon locked, after Windows Hello or Touch ID
    /// confirms the user. Works only while quick unlock is on and within its
    /// time limit since the last unlock with another method; never for
    /// pairing, revoking or a vault this daemon has not unlocked.
    Hello,
    /// A password + phone passkey slot (or any FIDO2 slot that checks the
    /// PIN). The client ran the passkey itself, with the slot's
    /// `PasskeySlot::prf_input`, and sends the credential the phone used and
    /// its 32-byte PRF output.
    Passkey {
        password: Secret,
        credential_id: Vec<u8>,
        prf_output: SecretBytes,
    },
}

/// A slot a phone passkey can open, as `Request::PasskeySlots` lists it.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct PasskeySlot {
    /// The passkey's credential ID.
    pub credential_id: Vec<u8>,
    /// Relying party ID the passkey was made for.
    pub rp_id: String,
    /// PRF input to ask the passkey for.
    pub prf_input: [u8; 32],
}

/// What a paired client may do.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientScope {
    /// Everything: the command-line client.
    Full,
    /// Status, unlock, lock, origin lookups, filling a matching login, TOTP
    /// for a matching login, filling cards and identities into https pages
    /// (cards only after the user confirms in vaultd's own window) and
    /// generation: the browser's native host.
    Autofill,
}

/// Character classes for `Generate`.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct GenerateOptions {
    /// Length in characters.
    pub length: u16,
    /// Include symbols.
    pub symbols: bool,
    /// Drop look-alike characters.
    pub avoid_ambiguous: bool,
}

impl Default for GenerateOptions {
    fn default() -> Self {
        GenerateOptions {
            length: 24,
            symbols: true,
            avoid_ambiguous: false,
        }
    }
}

/// What `GenerateStyled` makes.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum PasswordStyle {
    /// Random characters.
    Random(GenerateOptions),
    /// Random words, as the UK NCSC's "three random words".
    Words {
        /// 3 to 10.
        words: u8,
        /// Up to 3 characters between words; may be empty.
        separator: String,
        /// Start each word with a capital letter.
        capitalize: bool,
        /// End with a digit and a symbol.
        number_and_symbol: bool,
    },
    /// Apple style: `fokjyb-Xewpud-hamu4s`.
    Apple,
}

impl Default for PasswordStyle {
    fn default() -> Self {
        PasswordStyle::Random(GenerateOptions::default())
    }
}

impl PasswordStyle {
    /// NCSC's three random words, written together with capitals.
    pub fn three_random_words() -> Self {
        PasswordStyle::Words {
            words: 3,
            separator: String::new(),
            capitalize: true,
            number_and_symbol: false,
        }
    }

    /// The generator style this asks for, with the length kept to 8 to 256.
    pub fn to_core(&self) -> vault_core::generator::Style {
        use vault_core::generator::{Charset, Style};
        match self {
            PasswordStyle::Random(o) => Style::Random {
                length: usize::from(o.length.clamp(8, 256)),
                charset: Charset {
                    symbols: o.symbols,
                    avoid_ambiguous: o.avoid_ambiguous,
                    ..Charset::default()
                },
            },
            PasswordStyle::Words {
                words,
                separator,
                capitalize,
                number_and_symbol,
            } => Style::Words {
                words: usize::from(*words),
                separator: separator.clone(),
                capitalize: *capitalize,
                number_and_symbol: *number_and_symbol,
            },
            PasswordStyle::Apple => Style::Apple,
        }
    }
}

/// Formats accepted by `Import`.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImportFormat {
    /// Bitwarden unencrypted JSON export.
    BitwardenJson,
    /// Chrome / Edge / Firefox password CSV export.
    BrowserCsv,
    /// Zoho Vault CSV export.
    ZohoCsv,
}

/// Keys `GenerateKey` can make.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyKind {
    /// SSH Ed25519.
    SshEd25519,
    /// SSH ECDSA on NIST P-256.
    SshEcdsaP256,
}

/// Requests a client can make.
// Items are large, but a request lives for one round trip; boxing buys nothing.
#[allow(clippy::large_enum_variant)]
#[derive(Serialize, Deserialize)]
pub enum Request {
    /// Daemon and vault state. No token needed.
    Status,
    /// Create a new vault with a password slot and a recovery slot. Only when
    /// no vault exists. Returns the recovery code and a client token.
    Init {
        password: Secret,
        client_name: String,
    },
    /// Pair this client. Returns a client token. With a `method`, by proving
    /// that factor; without one, the daemon asks the user in an approval
    /// window it opens itself, so a client cannot approve its own pairing.
    Pair {
        client_name: String,
        scope: ClientScope,
        method: Option<UnlockMethod>,
    },
    /// Unlock the vault.
    Unlock { method: UnlockMethod },
    /// Lock the vault and zeroize keys. With quick unlock on, the daemon
    /// keeps the vault key wrapped in memory so Windows Hello or Touch ID can re-open it.
    Lock,
    /// Lock the vault and also forget the quick unlock key, so the next
    /// unlock needs a full method.
    LockFully,
    /// Turn quick unlock with Windows Hello or Touch ID on for `hours` after each full
    /// unlock (1 to 24), or off with 0. Turning it on asks for Windows Hello or Touch ID
    /// once, so a client cannot enable it without the user.
    SetQuickUnlock { hours: u32 },
    /// List keyslots.
    ListSlots,
    /// Enroll another password-only slot.
    AddPasswordSlot { password: Secret, label: String },
    /// Enroll a FIDO2 security key (touch required).
    AddFido2Slot {
        password: Secret,
        pin: Option<Secret>,
        require_uv: bool,
        label: String,
    },
    /// Enroll this machine's TPM.
    AddTpmSlot {
        password: Secret,
        pin: Option<Secret>,
        bind_pcr7: bool,
        label: String,
    },
    /// Enroll a new recovery slot; returns its code.
    AddRecoverySlot { label: String },
    /// Remove a slot without rotating keys.
    RemoveSlot { slot: SlotId },
    /// Rotate the vault key, keeping only the listed slots (each re-proved).
    Revoke { keep: Vec<(SlotId, UnlockMethod)> },
    /// Summaries of all items.
    ListItems,
    /// One item in full.
    GetItem { id: ItemId },
    /// Create (id = None) or replace an item.
    PutItem { id: Option<ItemId>, item: ItemData },
    /// Delete an item.
    DeleteItem { id: ItemId },
    /// Items that may be filled on this origin. The caller must take the
    /// origin from the browser, never from page content.
    FindForOrigin { origin: String },
    /// One item for filling, only if one of its URLs may be filled on `origin`.
    GetForFill { id: ItemId, origin: String },
    /// TOTP code for filling, only if the item may be filled on `origin`.
    TotpForFill { id: ItemId, origin: String },
    /// Cards and identities that may be offered on `origin`: any `https`
    /// page, since they are not bound to sites. Summaries only.
    FormItems { origin: String },
    /// An identity's details for filling into a form on the `https` `origin`.
    IdentityForFill { id: ItemId, origin: String },
    /// A card's details for filling on the `https` `origin`. The daemon first
    /// asks the user to confirm in a window of its own, so a client cannot
    /// read cards without the user knowing.
    CardForFill { id: ItemId, origin: String },
    /// Logins whose title, username or address contains `query` (any case),
    /// for the browser's search of the whole vault. Summaries only.
    SearchForFill { query: String },
    /// A login saved for another website, to fill into the `https` page
    /// `origin`. The daemon asks the user in a window of its own first, and
    /// releases only the username and password.
    GetForFillElsewhere { id: ItemId, origin: String },
    /// Save a login that the `https` page `origin` signed up with or changed
    /// a password on. A new login is added (answer `ItemSaved`); one already
    /// saved unchanged answers `Ok`; a new password for a saved username is
    /// changed only after the user confirms in the daemon's window.
    SaveLogin {
        origin: String,
        title: String,
        username: String,
        password: Secret,
    },
    /// Whether the page at `origin` should be trusted with logins: answers
    /// [`Response::PageCheck`]. The caller must take the origin from the
    /// browser, never from page content. Cached and rate-limited per site.
    CheckPage { origin: String },
    /// Whether `password`, typed by hand into a page at `origin`, is the
    /// password of a login saved for another site (another registrable
    /// domain): answers [`Response::Reused`] with that site. Rate-limited
    /// per site and overall.
    CheckReuse { origin: String, password: Secret },
    /// Current TOTP code for an item.
    Totp { id: ItemId },
    /// Generate a password.
    Generate { options: GenerateOptions },
    /// Import items from an export file's contents.
    Import { format: ImportFormat, data: Secret },
    /// Keep the vault in sync with a copy at `path`, usually in a folder
    /// that OneDrive, Google Drive or Dropbox syncs; `None` stops syncing.
    /// Needs no token while no vault exists here, so a new device can join
    /// a vault from its synced copy (then pair with `Pair` and a method).
    SetSync { path: Option<String> },
    /// Merge the synced copy now instead of at the next check.
    SyncNow,
    /// Generate a key inside the daemon and store it as a new item.
    GenerateKey {
        title: String,
        kind: KeyKind,
        confirm: bool,
    },
    /// Store an SSH private key (OpenSSH format) as a new item.
    /// `passphrase` decrypts it if it is encrypted.
    ImportSshKey {
        title: String,
        private: Secret,
        passphrase: Option<Secret>,
        confirm: bool,
    },
    /// The public half of an item's key, in its usual text form.
    PublicKey { id: ItemId },
    /// Whether each use of an item's key needs the user's approval.
    SetKeyConfirm { id: ItemId, confirm: bool },
    /// The private key in its usual text form, only after proving an unlock
    /// factor again.
    ExportKey { id: ItemId, method: UnlockMethod },
    /// Generate an OpenPGP key for `user_id` ("Name <mail@example.com>"):
    /// classic (v4 Ed25519/Curve25519) or post-quantum (v6 ML-DSA/ML-KEM).
    GeneratePgpKey {
        title: String,
        user_id: String,
        post_quantum: bool,
        confirm: bool,
    },
    /// Store an OpenPGP secret key (armored or binary) as a new item.
    ImportPgpKey {
        title: String,
        key: SecretBytes,
        passphrase: Option<Secret>,
        confirm: bool,
    },
    /// Detached signature over `data` with an item's OpenPGP key.
    PgpSign {
        id: ItemId,
        data: Vec<u8>,
        armor: bool,
        /// A text signature (gpg's `--textmode`): line endings (LF or
        /// CRLF) do not change whether it verifies. Mail needs this.
        text: bool,
    },
    /// Decrypt a message with whichever OpenPGP key in the vault it is for.
    PgpDecrypt { message: Vec<u8> },
    /// Encrypt to the keys of the listed items and to the given certificates
    /// (armored or binary), optionally signing with an item's key.
    PgpEncrypt {
        to_items: Vec<ItemId>,
        to_certs: Vec<Vec<u8>>,
        data: SecretBytes,
        armor: bool,
        sign_with: Option<ItemId>,
    },
    /// Check a detached signature against the vault's OpenPGP keys and the
    /// given certificates.
    PgpVerify {
        data: Vec<u8>,
        signature: Vec<u8>,
        certs: Vec<Vec<u8>>,
    },
    /// The slots a phone passkey can open (security key slots that check the
    /// PIN included: the two are the same kind of slot), so the client can
    /// run the passkey before `Unlock` or `Pair` with `UnlockMethod::Passkey`.
    /// Only public header data, so no token needed.
    PasskeySlots,
    /// Enroll a phone passkey the client just created: its credential ID, the
    /// random PRF input it was asked for, and the PRF output.
    AddPasskeySlot {
        password: Secret,
        credential_id: Vec<u8>,
        prf_input: [u8; 32],
        prf_output: SecretBytes,
        label: String,
    },
    /// Programs allowed to use the Secret Service (Linux) since vaultd
    /// started.
    AppApprovals,
    /// Take back a program's Secret Service approval, or every program's
    /// (`None`); it is asked again on its next use.
    RevokeAppApproval { program: Option<String> },
    /// Copy every password from the Secret Service running now (GNOME
    /// Keyring or KWallet) into the vault as app passwords (Linux). Run it
    /// before vaultd takes over the Secret Service.
    ImportAppPasswords,
    /// Generate a password in any style. Added after `Generate`, which stays
    /// for older clients.
    GenerateStyled { style: PasswordStyle },
    /// A signed message with an item's OpenPGP key: the data inside the
    /// signature (gpg's `--sign`), or with `cleartext` a clear-signed text
    /// (`--clearsign`, always armored). `text` as for `PgpSign`.
    PgpSignMessage {
        id: ItemId,
        data: Vec<u8>,
        cleartext: bool,
        armor: bool,
        text: bool,
    },
    /// Like `PgpDecrypt`, but answers with the OpenPGP message that was
    /// inside the encryption, signatures and all (gpg's `--unwrap`), so the
    /// caller can check them.
    PgpUnwrap { message: Vec<u8> },
    /// List the automatic snapshots of the vault file, oldest first.
    Snapshots,
    /// The encrypted vault file (as it is now, or a snapshot by name) so a
    /// client can save it somewhere. Answers with `VaultFile`.
    ExportVault { snapshot: Option<String> },
    /// Items in the trash, newest first. Answers with `Trash`.
    ListTrash,
    /// Take an item out of the trash.
    RestoreItem { id: ItemId },
    /// Delete a trashed item for good.
    PurgeItem { id: ItemId },
    /// Delete everything in the trash for good.
    EmptyTrash,
    /// A login's earlier passwords, newest first. Answers with `History`.
    PasswordHistory { id: ItemId },
    /// The newest entries of the activity log. Answers with `Activity`.
    Activity { limit: u32 },
    /// Every device's synced, signed activity log. Answers with `ActivityAll`.
    ActivityAll,
    /// Give an OpenPGP key made by an older version hash, cipher and
    /// compression preferences (new self-signatures; same key). Answers with
    /// `PublicKey`, the updated certificate to hand out again.
    UpdatePgpPreferences { id: ItemId },
    /// Cloud sync's settings (kept in the vault, so every device has them)
    /// and this device's own access to the server. Answers with `Cloud`.
    CloudGet,
    /// Store cloud sync's settings in the vault, or remove them with `None`.
    CloudSet { settings: Option<CloudSettings> },
    /// Give this device its access to the cloud mailbox and keep the vault in
    /// sync with the mailbox copy that `vault-sync` mirrors (the `cloud`
    /// folder next to the vault file). `file` is the copy just downloaded,
    /// written there first so a new device can join from it. `None` stops
    /// cloud sync on this device. Like `SetSync`, needs no token while no
    /// vault exists here. Answers with `Status`.
    CloudAttach {
        device: Option<CloudDevice>,
        file: Option<Vec<u8>>,
    },
    /// This person's sharing card, for others to add them to a shared
    /// collection. Makes the sharing identity first, named `name`, if the
    /// vault has none yet. Answers with `SharingCard`.
    SharingIdentity { name: Option<String> },
    /// The shared collections this vault belongs to. Answers with `Collections`.
    Collections,
    /// Make a shared collection with this person as its owner. `device` is
    /// the access to its mailbox, which `vault-cloud` just made on the cloud
    /// sync server. Answers with `Collections`.
    CollectionCreate { name: String, device: CloudDevice },
    /// Add the person whose sharing card this is (owner only). Answers with
    /// `Collections`.
    CollectionAddMember {
        id: [u8; 16],
        name: String,
        card: String,
    },
    /// Remove a member and rotate the collection's key (owner only).
    /// Answers with `Collections`.
    CollectionRemoveMember { id: [u8; 16], member: [u8; 32] },
    /// Join a shared collection from a copy just downloaded with an invite
    /// link. Answers with `Collections`; the app then shows the owner's
    /// safety code to compare.
    CollectionJoin { device: CloudDevice, file: Vec<u8> },
    /// Stop using a shared collection on this person's devices. Answers with
    /// `Collections`.
    CollectionLeave { id: [u8; 16] },
    /// Move an item into a shared collection, or back to this person's own
    /// vault with `None`. Answers with `ItemSaved` (the item keeps its ID).
    MoveItem { id: ItemId, to: Option<[u8; 16]> },
    /// Make a passkey for a web page (docs/passkeys.md). The daemon decides
    /// which relying party `origin` may speak for, asks the user in its own
    /// window and saves the key before answering. The caller must take
    /// `origin` from the browser, never from page content.
    PasskeyCreate {
        origin: String,
        rp_id: Option<String>,
        challenge: Vec<u8>,
        user_handle: Vec<u8>,
        user_name: String,
        user_display_name: String,
        /// COSE algorithm numbers the website accepts.
        algorithms: Vec<i32>,
        /// Credential IDs the website already has for this account.
        exclude: Vec<Vec<u8>>,
        verification: UserVerification,
    },
    /// Sign in to a web page with a saved passkey, after asking the user.
    PasskeyGet {
        origin: String,
        rp_id: Option<String>,
        challenge: Vec<u8>,
        /// The credential IDs the website accepts; empty for any of its own.
        allow: Vec<Vec<u8>>,
        verification: UserVerification,
    },
    /// The device registry (docs/design/device-management.md 3.3): every
    /// device with a valid signed record. Full clients only.
    Devices,
    /// Rename this device in the registry (at most 64 bytes, no control
    /// characters). Only a device can write its own record.
    DeviceRename { name: String },
    /// Check the logins for reused, weak and old passwords and missing
    /// one-time codes (docs/design/vault-health.md). Full clients only.
    Health,
    /// Revoke another device (docs/design/device-management.md 4.2, steps
    /// 1 and 2). `keep` lists the slots to keep through the vault key
    /// rotation with their credentials, as for [`Request::Revoke`]; it must
    /// prove the password and a second factor (a FIDO2 key or phone
    /// passkey, a TPM slot with its PIN, or the recovery code). Writes the
    /// revocation and decision, or only a dispute record when this device is
    /// itself named by a revocation. `reason`: 1 lost or stolen, 2 retired,
    /// 3 other. Answered with [`Response::RevokePlan`]; the client then
    /// removes server access and sends [`Request::DeviceRevokeServer`] and
    /// [`Request::DeviceRevokeFinish`]. Sending it again for a device whose
    /// revoke did not finish resumes it. Full clients only.
    DeviceRevoke {
        device: u64,
        keep: Vec<(SlotId, UnlockMethod)>,
        reason: u8,
    },
    /// What the client did on the sync server for the revoke in progress
    /// (step 3): whether the device's access to the vault's own mailbox is
    /// gone (or there was none); fresh accesses to shared collections to
    /// keep in place of this person's old ones (`stored`, sent before the
    /// old ones are deleted, so a failure never leaves the person without
    /// one); and the collections whose old accesses are now deleted
    /// (`replaced`).
    /// `admin_replaced`: the server's admin key was replaced (step 9).
    /// `ticket` is the one in the [`RevokePlan`]: it shows that this
    /// device's user proved the password and a second factor for this
    /// revoke since the vault was unlocked.
    DeviceRevokeServer {
        device: u64,
        ticket: [u8; 32],
        own_removed: bool,
        stored: Vec<([u8; 16], CloudDevice)>,
        replaced: Vec<[u8; 16]>,
        admin_replaced: bool,
    },
    /// The rest of the revoke in progress (steps 4 to 11): the vault key
    /// rotation with `keep` (proved again), owned collections re-keyed,
    /// items marked as exposed. Answered with [`Response::DeviceRevoked`].
    DeviceRevokeFinish {
        device: u64,
        keep: Vec<(SlotId, UnlockMethod)>,
    },
    /// Give up the revoke in progress of `device`: only the note that it is
    /// not finished goes; its records stay, and what was done stays done.
    DeviceRevokeAbandon { device: u64 },
    /// Resolve a dispute (device-management.md 4.5): `keep` proves the
    /// password and a second factor as for [`Request::DeviceRevoke`]; one
    /// decision is written per device in `decisions` (`true`: keep it,
    /// `false`: revoke it), at an epoch above every record still counted.
    /// For a device decided *revoke*, the client then sends
    /// [`Request::DeviceRevoke`] for it, which carries on from step 3.
    DeviceResolve {
        decisions: Vec<(u64, bool)>,
        keep: Vec<(SlotId, UnlockMethod)>,
    },
}

/// What a website asked about checking who the user is.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum UserVerification {
    /// The request fails unless the user proves who they are.
    Required,
    /// Check if it can be done.
    Preferred,
    /// A click is enough.
    Discouraged,
}

/// Why a passkey request got no passkey.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum PasskeyRefusal {
    /// No saved passkey fits the request.
    NoPasskey,
    /// A passkey for this account is already saved.
    AlreadySaved,
    /// The website accepts no algorithm the vault supports.
    Unsupported,
    /// The user said no, or did not answer.
    Declined,
    /// The user chose a security key or phone instead.
    Elsewhere,
}

/// A member of a shared collection, as `Collections` lists it.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct MemberInfo {
    pub name: String,
    /// Fingerprint of the member's sharing identity.
    pub fingerprint: [u8; 32],
    /// Six groups of four digits to compare with the member.
    pub safety: String,
}

/// A shared collection this vault belongs to.
#[derive(Serialize, Deserialize, Clone)]
pub struct CollectionInfo {
    pub id: [u8; 16],
    pub name: String,
    /// Whether this person made it (and so can add and remove members).
    pub owner: bool,
    /// Every member, owner first.
    pub members: Vec<MemberInfo>,
    /// Items in it.
    pub items: usize,
    /// This person's access to the collection's mailbox.
    pub device: Option<CloudDevice>,
    /// Why it could not be opened or synced, if so.
    pub error: Option<String>,
    /// When it last merged a copy from the server (Unix seconds).
    pub last_sync: Option<u64>,
}

/// Cloud sync settings, stored in the vault under the setting name
/// [`CLOUD_SETTING`] (docs/cloud-sync.md). They reach every device through
/// the merge; no device keeps them anywhere else.
#[derive(Serialize, Deserialize, Clone)]
pub struct CloudSettings {
    /// The server, such as `https://vault-sync.example-name.workers.dev`.
    pub server: String,
    /// This vault's mailbox on the server: 32 lowercase hex characters.
    pub mailbox: String,
    /// The Cloudflare account the server runs in; empty for a server the
    /// user deployed by hand (`vault cloud setup --server`).
    pub account_id: String,
    /// The Worker's name in that account; empty for a hand-deployed server.
    pub worker: String,
    /// Creates mailboxes on the server; set on the Worker at setup.
    pub admin_key: Secret,
    /// The Cloudflare API token, kept only if the user chose to, for updating
    /// the server later without pasting a new one.
    pub api_token: Option<Secret>,
    /// For a server with its own certificate authority (the Docker server,
    /// `vault cloud setup --server URL --fingerprint FP`): that authority's
    /// certificate, PEM. Devices trust only it for this server. `None` for
    /// a server with a public certificate, such as Cloudflare's.
    pub ca_cert: Option<String>,
}

/// Name of the vault setting that holds [`CloudSettings`].
pub const CLOUD_SETTING: &str = "cloud-sync";

/// One device's own access to the cloud mailbox. Never synced: each device
/// has its own token, so a lost one can be removed on its own.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct CloudDevice {
    pub server: String,
    pub mailbox: String,
    /// This device's id on the server (16 hex characters).
    pub device: String,
    pub token: Secret,
    /// The server's own certificate authority, PEM ([`CloudSettings::ca_cert`]).
    pub ca_cert: Option<String>,
}

/// Name of the file in the cloud folder that holds a [`CloudDevice`].
pub const CLOUD_DEVICE_FILE: &str = "device.conf";
/// Name of the mailbox copy in the cloud folder.
pub const CLOUD_COPY_FILE: &str = "vault.svault";

impl CloudDevice {
    /// The `key=value` text kept in [`CLOUD_DEVICE_FILE`].
    pub fn to_text(&self) -> Secret {
        Secret::new(format!(
            "# Secret Vault cloud sync: this device's access to its mailbox.\n\
             # Written by vaultd; read by vault-sync. Keep it private.\n\
             server={}\nmailbox={}\ndevice={}\ntoken={}\n{}",
            self.server,
            self.mailbox,
            self.device,
            *self.token,
            // One line: base64 of the PEM.
            self.ca_cert
                .as_ref()
                .map(|c| format!("ca={}\n", data_encoding::BASE64.encode(c.as_bytes())))
                .unwrap_or_default()
        ))
    }

    /// Reads [`Self::to_text`]'s format.
    pub fn from_text(text: &str) -> Option<CloudDevice> {
        let get = |k: &str| {
            text.lines()
                .find_map(|l| l.strip_prefix(k)?.strip_prefix('='))
                .map(|v| v.trim().to_owned())
                .filter(|v| !v.is_empty())
        };
        Some(CloudDevice {
            server: get("server")?,
            mailbox: get("mailbox")?,
            device: get("device")?,
            token: Secret::new(get("token")?),
            ca_cert: match get("ca") {
                Some(b) => {
                    Some(String::from_utf8(data_encoding::BASE64.decode(b.as_bytes()).ok()?).ok()?)
                }
                None => None,
            },
        })
    }
}

/// Name of the file in the cloud folder where `vault-sync` says how it is
/// doing ([`HelperStatus`]).
pub const CLOUD_HELPER_FILE: &str = "helper.status";

/// What `vault-sync` last said about itself, rewritten at least once a
/// minute while it runs.
#[derive(Serialize, Deserialize, Default, Clone, Debug, PartialEq, Eq)]
pub struct HelperStatus {
    /// When it wrote this (Unix seconds); older than a few minutes means it
    /// is not running.
    pub written: u64,
    /// When the server last answered; 0 if never.
    pub reached: u64,
    /// Whether it is listening for changes (the WebSocket is open).
    pub watching: bool,
    /// Why the last attempt failed, if it did.
    pub error: Option<String>,
}

impl HelperStatus {
    /// The text kept in [`CLOUD_HELPER_FILE`].
    pub fn to_text(&self) -> String {
        format!(
            "written={}\nreached={}\nwatching={}\n{}",
            self.written,
            self.reached,
            self.watching,
            self.error
                .as_ref()
                .map(|e| format!("error={}\n", e.replace('\n', " ")))
                .unwrap_or_default()
        )
    }

    pub fn from_text(text: &str) -> Option<HelperStatus> {
        let get = |k: &str| {
            text.lines()
                .find_map(|l| l.strip_prefix(k)?.strip_prefix('='))
                .map(str::trim)
        };
        Some(HelperStatus {
            written: get("written")?.parse().ok()?,
            reached: get("reached")?.parse().ok()?,
            watching: get("watching")? == "true",
            error: get("error").map(|e| e.chars().take(300).collect()),
        })
    }
}

/// What `CloudGet` answers.
#[derive(Serialize, Deserialize, Default, Clone)]
pub struct CloudInfo {
    /// The vault's cloud settings; `None` while locked or not set up.
    pub settings: Option<CloudSettings>,
    /// This device's access, if it has joined.
    pub device: Option<CloudDevice>,
    /// What the `vault-sync` helper last said, if it ever ran here.
    pub helper: Option<HelperStatus>,
}

/// One device's synced activity log (`Request::ActivityAll`).
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct DeviceLog {
    pub device_id: u64,
    /// Whether this is the device the daemon runs on.
    pub own: bool,
    /// `intact`, `gap`, `broken`, or `unverified` when no key is known.
    pub status: String,
    /// Oldest first.
    pub entries: Vec<LogLine>,
    /// The device's public key bytes, when known (for `--export`).
    pub key: Option<Vec<u8>>,
    /// The stored segment records, for `--export`.
    pub segments: Vec<Vec<u8>>,
}

/// One entry of a device's synced log, as shown.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct LogLine {
    pub seq: u64,
    pub time: u64,
    pub event: String,
    pub ok: bool,
    pub item: Option<ItemId>,
    /// The item's title now, if it still exists.
    pub title: Option<String>,
    pub client: String,
}

/// One line of the activity log (`Request::Activity`).
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ActivityEntry {
    /// Seconds since the Unix epoch.
    pub time: u64,
    /// What happened, as a short word such as `unlock` or `read-item`.
    pub event: String,
    /// The paired client or program that asked.
    pub who: String,
    /// Whether it worked.
    pub ok: bool,
}

/// A device in the registry (`Request::Devices`).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfo {
    pub id: u64,
    pub name: String,
    /// "Linux", "Windows", "macOS", "iPhone or iPad" or "Android".
    pub platform: String,
    /// When it enrolled, seconds since the Unix epoch.
    pub created: u64,
    /// The day it was last unlocked (00:00 UTC), seconds since the Unix epoch.
    pub last_seen: u64,
    /// Six groups of four digits from its device key's fingerprint.
    pub safety_code: String,
    pub key_epoch: u64,
    /// This is the device answering.
    pub this_device: bool,
    /// Set when the record looks put back or swapped (an older epoch than
    /// seen before, or another key at the same epoch).
    pub warning: Option<String>,
    /// From the revocation records (device-management.md 4.5): "active",
    /// "kept", "revoked, not settled", "revoked" or "disputed".
    pub state: String,
    /// A revoke of this device that this device started and did not finish
    /// (for example "server access not yet removed").
    pub revoke_note: Option<String>,
}

/// A login named in a health report: its id and title, never its password.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct HealthItem {
    pub id: ItemId,
    pub title: String,
    /// `https://<site>/.well-known/change-password` for the login's first
    /// address. The client opens it in the browser; nothing fetches it.
    pub change_url: Option<String>,
}

/// Whether the offline breach list is usable (docs/design/vault-health.md 5).
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub enum BreachState {
    /// No breach list is installed: "download the breach list to check".
    #[default]
    NotInstalled,
    /// A file is there but cannot be trusted (signature, checksum or layout
    /// failed); the text says why. Nothing was checked against it.
    Unusable(String),
    /// Installed and verified.
    Installed {
        /// Unix seconds of the Pwned Passwords download it was built from.
        date: u64,
        /// Passwords in the list.
        entries: u64,
        /// File size in bytes.
        size: u64,
    },
}

/// What `Request::Health` found. Worked out inside `vaultd`; no password
/// leaves it, and nothing is sent over the network.
#[derive(Serialize, Deserialize, Debug, Clone, Default, PartialEq, Eq)]
pub struct HealthReport {
    /// How many logins were checked (not in the trash).
    pub checked: u32,
    /// Groups of logins that share one password.
    pub reused: Vec<Vec<HealthItem>>,
    /// Easy to guess.
    pub weak: Vec<HealthItem>,
    /// Not changed for over a year.
    pub old: Vec<HealthItem>,
    /// A website but no one-time code.
    pub no_code: Vec<HealthItem>,
    /// Probably in the Pwned Passwords list. About 1 in 256 passwords that
    /// were never leaked is flagged too, so this is "likely", never "certain".
    pub breached: Vec<HealthItem>,
    /// The site supports one-time codes (built-in list) and the login has none.
    pub twofa: Vec<HealthItem>,
    /// State of the breach list.
    pub breach: BreachState,
    /// Was in the vault when a device was revoked, and its password not
    /// changed since (device-management.md 4.2 step 10).
    pub exposed: Vec<HealthItem>,
}

/// An item in the trash (`Request::ListTrash`).
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct TrashedItem {
    pub id: ItemId,
    pub kind: ItemKind,
    pub title: String,
    pub subtitle: String,
    /// When it went to the trash, seconds since the Unix epoch.
    pub trashed_at: u64,
    /// When it will be deleted for good, seconds since the Unix epoch.
    pub purge_at: u64,
}

/// A kept copy of the vault file (`Request::Snapshots`).
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct SnapshotInfo {
    /// Its name, for `ExportVault`.
    pub name: String,
    /// When it was taken, seconds since the Unix epoch.
    pub taken: u64,
    /// Size in bytes.
    pub size: u64,
}

/// A program allowed to use the Secret Service.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct AppApproval {
    /// Its executable.
    pub program: String,
    /// When it was allowed, seconds since the Unix epoch.
    pub since: u64,
}

/// Public slot information.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct SlotInfo {
    /// Slot ID.
    pub id: SlotId,
    /// `password`, `fido2`, `tpm`, `recovery` or `reserved`.
    pub kind: String,
    /// User label.
    pub label: String,
    /// Set when the slot needs attention: an old Windows TPM slot that no
    /// longer unlocks, or a password-only slot next to hardware slots. Says
    /// what to do about it.
    pub warning: Option<String>,
}

/// Item summary for listings: no password, card number or TOTP secret.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct ItemSummary {
    /// Item ID.
    pub id: ItemId,
    /// What the item is.
    pub kind: ItemKind,
    /// Title.
    pub title: String,
    /// [`ItemData::subtitle`]: username, card network and last four digits,
    /// or identity name.
    pub subtitle: String,
    /// URLs.
    pub urls: Vec<String>,
    /// Whether a TOTP seed is stored.
    pub has_totp: bool,
    /// The item's key, if any: algorithm and fingerprint.
    pub key: Option<String>,
    /// Whether each use of the item's key needs the user's approval.
    pub key_confirm: bool,
    /// The shared collection the item is in (ID and name); `None` for this
    /// person's own vault.
    #[serde(default)]
    pub collection: Option<([u8; 16], String)>,
}

/// The label shown once next to an SSH key, a passkey or a classic OpenPGP
/// key; [`not_quantum_safe`] gives the line that explains it.
pub const NOT_QUANTUM_SAFE: &str = "Not quantum-safe";

/// What kind of key an item holds, for [`quantum_note`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyFamily {
    Ssh,
    OpenPgp { post_quantum: bool },
}

/// Why an item's key is not quantum-safe, in one line, or `None` when it is
/// (a post-quantum OpenPGP key) or the item holds no key. A passkey item
/// (`kind`) needs no `key`.
pub fn quantum_note(kind: ItemKind, key: Option<KeyFamily>) -> Option<&'static str> {
    match key {
        Some(KeyFamily::OpenPgp { post_quantum }) => (!post_quantum).then_some(
            "A classic OpenPGP key, for people whose software can't use post-quantum keys yet.",
        ),
        Some(KeyFamily::Ssh) => {
            Some("SSH has no post-quantum key type yet; servers decide what they accept.")
        }
        None if kind == ItemKind::Passkey => {
            Some("Websites' passkey standard (WebAuthn) has no post-quantum algorithm yet.")
        }
        None => None,
    }
}

/// [`quantum_note`] from [`ItemSummary::key`], the daemon's description,
/// which starts with "OpenPGP" and the primary key's algorithm for OpenPGP
/// keys and with the algorithm for SSH keys.
pub fn not_quantum_safe(kind: ItemKind, key: Option<&str>) -> Option<&'static str> {
    let family = key.map(|k| match k.strip_prefix("OpenPGP") {
        Some(rest) => KeyFamily::OpenPgp {
            post_quantum: rest.contains("MlDsa") || rest.contains("SlhDsa"),
        },
        None => KeyFamily::Ssh,
    });
    quantum_note(kind, family)
}

impl ItemSummary {
    /// See [`not_quantum_safe`].
    pub fn not_quantum_safe(&self) -> Option<&'static str> {
        not_quantum_safe(self.kind, self.key.as_deref())
    }
}

/// Daemon state.
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct StatusInfo {
    /// A vault file exists.
    pub initialized: bool,
    /// The vault is unlocked.
    pub unlocked: bool,
    /// Write counter of the unlocked vault.
    pub generation: Option<u64>,
    /// The file on disk is older than one seen before: writes are refused.
    pub rollback_detected: bool,
    /// Seconds until auto-lock.
    pub idle_lock_in: Option<u64>,
    /// Folder sync, if it is on.
    pub sync: Option<SyncInfo>,
    /// Quick unlock with Windows Hello or Touch ID.
    pub quick_unlock: QuickUnlockInfo,
    /// Passkeys can be kept: a security key is enrolled, or quick unlock
    /// with Windows Hello or Touch ID is on (not polkit on Linux). Older
    /// daemons do not send it.
    #[serde(default)]
    pub passkeys_ready: bool,
}

/// Quick unlock state.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct QuickUnlockInfo {
    /// This daemon can use Windows Hello or Touch ID.
    pub supported: bool,
    /// Hours quick unlock lasts after a full unlock; 0 means off.
    pub hours: u32,
    /// While the vault is locked: quick unlock can open it until this time
    /// (Unix seconds). `None` when it cannot.
    pub until: Option<u64>,
}

/// Folder sync state.
#[derive(Serialize, Deserialize, Debug, Clone, Default)]
pub struct SyncInfo {
    /// The synced copy.
    pub path: String,
    /// When the copies were last merged (Unix seconds), if they were.
    pub last_sync: Option<u64>,
    /// Why the last attempt failed, if it did.
    pub error: Option<String>,
    /// Items edited on two devices at once since the daemon started; each
    /// losing edit was kept as a copy titled "(conflict)".
    pub conflicts: u64,
    /// Other copies next to the synced one (such as a cloud service's
    /// conflict copies) that were merged in and can be deleted.
    pub other_copies: Vec<String>,
}

/// Responses.
#[allow(clippy::large_enum_variant)]
#[derive(Serialize, Deserialize)]
pub enum Response {
    /// Success with nothing to return.
    Ok,
    /// Failure, with a message safe to show.
    Error(String),
    /// Daemon state.
    Status(StatusInfo),
    /// Vault created.
    Initialized {
        recovery_code: Secret,
        token: ClientToken,
    },
    /// Client paired.
    Paired { token: ClientToken },
    /// Keyslots.
    Slots(Vec<SlotInfo>),
    /// A slot was added; recovery slots also return their code.
    SlotAdded {
        id: SlotId,
        recovery_code: Option<Secret>,
    },
    /// Slots removed by a revoke.
    Revoked {
        removed: Vec<SlotId>,
        /// The ones among `removed` that were old Windows TPM slots
        /// (`VWTPM1`), which a revoke never keeps.
        #[serde(default)]
        old_windows_removed: Vec<SlotId>,
    },
    /// Item summaries.
    Items(Vec<ItemSummary>),
    /// One item.
    Item { id: ItemId, item: ItemData },
    /// ID of a created or replaced item.
    ItemSaved { id: ItemId },
    /// TOTP code.
    Totp { code: Secret, remaining: u64 },
    /// Generated password.
    Generated(Secret),
    /// What an import did.
    Imported {
        /// Items stored.
        added: usize,
        /// Items skipped because the vault already had them.
        duplicates: usize,
        /// Logins stored next to an existing one with another password.
        conflicts: usize,
        /// Which sites and accounts conflict, one line each.
        conflict_sites: Vec<String>,
    },
    /// A public key.
    PublicKey(String),
    /// An exported private key.
    ExportedKey(Secret),
    /// Output that is not secret: a signature or ciphertext.
    Bytes(Vec<u8>),
    /// Decrypted data, and the title of the key that decrypted it.
    Decrypted { plaintext: SecretBytes, key: String },
    /// A good signature, by this key (fingerprint and user ID).
    Verified(String),
    /// Slots a phone passkey can open.
    PasskeySlots(Vec<PasskeySlot>),
    /// Programs allowed to use the Secret Service.
    AppApprovals(Vec<AppApproval>),
    /// Passwords copied from another Secret Service: how many were added,
    /// how many the vault already had, and the collections that stayed
    /// locked (their passwords were not read).
    AppPasswordsImported {
        imported: usize,
        already: usize,
        skipped: Vec<String>,
    },
    /// The snapshots of the vault file, oldest first.
    Snapshots(Vec<SnapshotInfo>),
    /// The trash, newest first.
    Trash(Vec<TrashedItem>),
    /// A login's earlier passwords, newest first, with when each was replaced.
    History(Vec<(u64, Secret)>),
    /// The activity log, newest first.
    Activity(Vec<ActivityEntry>),
    /// The synced activity log of every device (`Request::ActivityAll`).
    ActivityAll {
        vault_id: [u8; 16],
        devices: Vec<DeviceLog>,
    },
    /// Cloud sync settings and this device's access.
    Cloud(CloudInfo),
    /// This person's sharing card (`SharingIdentity`).
    SharingCard {
        name: String,
        /// The text to send to the collection's owner.
        card: String,
        /// Six groups of four digits to compare when adding.
        safety: String,
        /// Fingerprint of this person's sharing identity.
        fingerprint: [u8; 32],
    },
    /// The shared collections this vault belongs to.
    Collections(Vec<CollectionInfo>),
    /// A new passkey, saved, and what the website is told about it.
    PasskeyMade {
        credential_id: Vec<u8>,
        client_data_json: Vec<u8>,
        authenticator_data: Vec<u8>,
        attestation_object: Vec<u8>,
        /// DER `SubjectPublicKeyInfo`.
        public_key: Vec<u8>,
        algorithm: i32,
    },
    /// A signed sign-in.
    PasskeySigned {
        credential_id: Vec<u8>,
        client_data_json: Vec<u8>,
        authenticator_data: Vec<u8>,
        signature: Vec<u8>,
        user_handle: Vec<u8>,
    },
    /// The vault made no answer for the website.
    PasskeyRefused(PasskeyRefusal),
    /// What [`Request::CheckPage`] found: `None` for a page that may be
    /// trusted with the logins bound to it.
    PageCheck(Option<PageWarning>),
    /// What [`Request::CheckReuse`] found: the site the password is saved
    /// for, if it is another one.
    Reused(Option<String>),
    /// What [`Request::Devices`] found.
    Devices(Vec<DeviceInfo>),
    /// What [`Request::Health`] found.
    Health(HealthReport),
    /// What [`Request::DeviceRevoke`] did and what is left for the client.
    RevokePlan(RevokePlan),
    /// What [`Request::DeviceRevokeFinish`] did.
    DeviceRevoked(RevokeReport),
}

/// The name a person's access to a shared collection's mailbox has on the
/// server: `member-` and the first 8 bytes of their sharing identity's
/// fingerprint in hex. The owner removes every access whose name is not a
/// current member's.
pub fn member_access_name(fingerprint: &[u8; 32]) -> String {
    format!(
        "member-{}",
        data_encoding::HEXLOWER.encode(&fingerprint[..8])
    )
}

/// The server part of a device revoke, for the client to do
/// (device-management.md 4.2 step 3).
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct RevokePlan {
    pub device: u64,
    pub name: String,
    /// This device is itself named by a revocation, or the target revoked
    /// it: a dispute record was written and nothing else happens. Resolve
    /// the dispute first.
    pub disputed: bool,
    /// The target's id on the vault's own mailbox, when its registry record
    /// names one that no other record also claims. `None`: not known (an
    /// older record); the client lists the server's devices instead.
    pub cloud_device: Option<String>,
    /// The target's server access was already removed by an earlier try.
    pub own_removed: bool,
    /// Shared collections whose access (one per person, shared by all of
    /// their devices, so the target knows it) must be replaced.
    pub collections: Vec<RevokeAccess>,
    /// Ids on the vault's own mailbox that a registry record of a device
    /// that is not revoked claims, this device's own included: every other
    /// access on the mailbox is removed (the target, holding the vault, may
    /// have made more than one).
    pub keep_cloud: Vec<String>,
    /// The server's admin key was already replaced by an earlier try.
    pub admin_replaced: bool,
    /// For [`Request::DeviceRevokeServer`].
    pub ticket: [u8; 32],
}

/// One shared collection access to replace.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq)]
pub struct RevokeAccess {
    pub id: [u8; 16],
    pub name: String,
    /// This person owns the collection.
    pub owner: bool,
    /// The access to replace.
    pub access: CloudDevice,
    /// The name this person's accesses have on the server (`member-` and
    /// 16 hex digits of their identity's fingerprint).
    pub access_name: String,
    /// For an owned collection: the access names of every current member;
    /// any other access on its mailbox is removed too.
    pub members: Vec<String>,
}

/// What a device revoke did (device-management.md 4.2).
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct RevokeReport {
    pub device: u64,
    pub name: String,
    /// Slots removed by the vault key rotation, to enrol again.
    pub removed: Vec<SlotId>,
    /// Shared collections whose key was rotated.
    pub collections_rotated: Vec<String>,
    /// Items marked "exposed to a revoked device".
    pub items_marked: u32,
    /// Steps not done, each with why: the user must know.
    pub not_done: Vec<String>,
    /// Kept in progress: the server part is not finished; send
    /// [`Request::DeviceRevoke`] again later to finish it.
    pub unfinished: bool,
}

/// Why a page is not trusted with logins (phishing defence, docs/browser.md).
/// Logins are not filled on such a page unless one is saved for exactly its
/// origin.
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
pub enum PageWarning {
    /// The address looks like `saved`, a site (registrable domain) with
    /// saved logins, but is another one. `also_saved`: the page's own site
    /// has saved logins too (two saved sites imitate each other).
    Lookalike {
        saved: String,
        why: Lookalike,
        also_saved: bool,
    },
    /// An internationalized address that mixes alphabets.
    MixedScript,
    /// The address is a bare IP address.
    IpAddress,
    /// Plain `http` (not `localhost`).
    NotHttps,
}

/// How a page's address imitates a saved site's.
#[derive(Serialize, Deserialize, Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Lookalike {
    /// Looks the same: Unicode confusables (UTS #39 skeleton), digits for
    /// letters (`paypa1`), `rn` for `m`.
    Confusable,
    /// Mixes alphabets and is close to the saved name.
    MixedScript,
    /// The saved name appears in front of another site, or as a word of
    /// its name (`paypal.com.evil.example`, `accounts-google.com.example`,
    /// `paypal-secure.com`).
    BrandElsewhere,
    /// One or two letters away from the saved name.
    Typo,
}

impl Lookalike {
    /// The name the extension uses.
    pub fn name(self) -> &'static str {
        match self {
            Lookalike::Confusable => "confusable",
            Lookalike::MixedScript => "mixedScript",
            Lookalike::BrandElsewhere => "brandElsewhere",
            Lookalike::Typo => "typo",
        }
    }
}

/// Encode `value` with postcard into one exactly sized buffer, locked in
/// RAM where the system allows and wiped when dropped. `postcard::to_allocvec`
/// grows its `Vec` as it goes, and each reallocation leaves a partial
/// plaintext copy in freed memory; this never reallocates.
pub fn to_secret_vec<T: Serialize + ?Sized>(
    value: &T,
) -> Result<vault_core::SecretVec, postcard::Error> {
    let n = postcard::experimental::serialized_size(value)?;
    let out = postcard::to_extend(value, vault_core::SecretVec::with_capacity(n))?;
    debug_assert_eq!(out.len(), n, "postcard size estimate was wrong");
    Ok(out)
}

/// Write one frame: u32 little-endian length, then postcard bytes.
pub fn write_frame<W: Write, T: Serialize>(w: &mut W, value: &T) -> io::Result<()> {
    let bytes = to_secret_vec(value).map_err(io::Error::other)?;
    if bytes.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    w.write_all(&(bytes.len() as u32).to_le_bytes())?;
    w.write_all(&bytes)?;
    w.flush()
}

/// Read one frame written by [`write_frame`].
pub fn read_frame<R: Read, T: DeserializeOwned>(r: &mut R) -> io::Result<T> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len)?;
    let len = u32::from_le_bytes(len) as usize;
    if len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "frame too large",
        ));
    }
    // Locked and wiped on drop: frames carry passwords and items.
    let mut buf = vault_core::SecretVec::zeroed(len);
    r.read_exact(&mut buf)?;
    postcard::from_bytes(&buf).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}

/// Hex encoding for IDs in user-facing tools.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Parse a 16-byte ID from hex.
pub fn parse_id(s: &str) -> Option<[u8; 16]> {
    if s.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    for (i, o) in out.iter_mut().enumerate() {
        *o = u8::from_str_radix(s.get(2 * i..2 * i + 2)?, 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    #[test]
    fn cloud_device_text_round_trips() {
        let d = super::CloudDevice {
            server: "https://vault-sync.example-name.workers.dev".into(),
            mailbox: "0123456789abcdef0123456789abcdef".into(),
            device: "0011223344556677".into(),
            token: super::Secret::new("A".repeat(43)),
            ca_cert: None,
        };
        assert!(super::CloudDevice::from_text(&d.to_text()) == Some(d.clone()));
        let own = super::CloudDevice {
            ca_cert: Some("-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n".into()),
            ..d
        };
        assert!(super::CloudDevice::from_text(&own.to_text()) == Some(own));
        assert!(super::CloudDevice::from_text("server=x\n").is_none());
        let h = super::HelperStatus {
            written: 1_700_000_000,
            reached: 1_699_999_990,
            watching: true,
            error: Some("could not reach the server".into()),
        };
        assert_eq!(super::HelperStatus::from_text(&h.to_text()), Some(h));
    }

    use super::*;

    #[test]
    fn frames_round_trip_and_reject_oversize() {
        let mut buf = Vec::new();
        write_frame(
            &mut buf,
            &Envelope {
                token: None,
                request: Request::Status,
            },
        )
        .unwrap();
        let env: Envelope = read_frame(&mut buf.as_slice()).unwrap();
        assert!(matches!(env.request, Request::Status));

        let mut big = ((MAX_FRAME + 1) as u32).to_le_bytes().to_vec();
        big.extend_from_slice(&[0; 8]);
        assert!(read_frame::<_, Envelope>(&mut big.as_slice()).is_err());
    }

    #[test]
    fn secret_encodings_are_one_exact_allocation() {
        let item = {
            let mut i = ItemData::new(ItemKind::Login, "bank");
            i.password = "p".repeat(10_000);
            i.notes = "n".repeat(100_000);
            i
        };
        let resp = Response::Item { id: [1; 16], item };
        let bytes = to_secret_vec(&resp).unwrap();
        assert!(bytes.capacity() >= bytes.len() && bytes.capacity() < bytes.len() + (64 << 10));
        assert_eq!(
            bytes.as_slice(),
            postcard::to_allocvec(&resp).unwrap().as_slice()
        );
    }

    #[test]
    fn ids_round_trip_as_hex() {
        let id = [0xab; 16];
        assert_eq!(parse_id(&hex(&id)), Some(id));
        assert_eq!(parse_id("zz"), None);
    }
}
