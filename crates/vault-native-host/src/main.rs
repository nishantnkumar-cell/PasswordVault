//! Native messaging host for the autofill extension. The browser starts it and
//! talks JSON over stdin/stdout (u32 native-endian length, then UTF-8 JSON);
//! it relays each message to `vaultd` with a token of `Autofill` scope, so the
//! daemon itself refuses anything beyond origin-bound lookups and fills.
//!
//! It pairs itself when the extension asks (`{"type":"pair"}`): vaultd shows
//! its own approval window. `vault-native-host --pair [--password]` does the
//! same from a terminal, or pairs by typing the vault password instead.
//! `vault-native-host --install CHROME_EXTENSION_ID [FIREFOX_EXTENSION_ID]`
//! writes the browsers' host manifests.

#![forbid(unsafe_code)]

use std::io::{self, Read, Write};
use std::path::PathBuf;

use serde::Deserialize;
use serde_json::{Value, json};
use vault_ipc::{
    ClientScope, ClientToken, Envelope, GenerateOptions, PageWarning, PasswordStyle, Request,
    Response, UnlockMethod, hex, local, parse_id, read_frame, write_frame,
};
use zeroize::Zeroizing;

mod passkey;

const HOST_NAME: &str = "dev.passwordvault.host";
/// Chrome's limit on a message from the host.
const MAX_OUT: usize = 1 << 20;
/// Messages from the extension are small; refuse anything large.
const MAX_IN: usize = 64 << 10;

#[cfg(unix)]
fn home(rel: &str) -> PathBuf {
    PathBuf::from(std::env::var_os("HOME").unwrap_or_default()).join(rel)
}

fn token_path() -> PathBuf {
    local::config_dir().join("native-host-token")
}

/// Messages the extension sends. The origin always comes from the
/// extension's background script, which takes it from the browser.
#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub(crate) enum HostRequest {
    Status,
    Pair,
    Unlock {
        password: Zeroizing<String>,
    },
    Lock,
    /// Unlock with Touch ID, Windows Hello or (Linux) polkit while quick
    /// unlock is open.
    #[serde(rename = "quickUnlock")]
    QuickUnlock,
    /// Start the desktop app.
    #[serde(rename = "openApp")]
    OpenApp,
    Find {
        origin: String,
    },
    Fill {
        id: String,
        origin: String,
    },
    Totp {
        id: String,
        origin: String,
    },
    Forms {
        origin: String,
    },
    /// Logins anywhere in the vault matching `query`: titles and usernames.
    Search {
        query: String,
    },
    /// A login saved for another website, filled here once the user agrees
    /// in vaultd's window.
    #[serde(rename = "fillElsewhere")]
    FillElsewhere {
        id: String,
        origin: String,
    },
    /// A login a page signed up or changed a password with.
    Save {
        origin: String,
        title: String,
        username: String,
        secret: Zeroizing<String>,
    },
    /// Whether the page should be trusted with logins (lookalikes, IP
    /// addresses, plain http).
    Check {
        origin: String,
    },
    /// Whether a password the user typed into the page is saved for
    /// another site. Answers only that site, never the password.
    Reuse {
        origin: String,
        secret: Zeroizing<String>,
    },
    #[serde(rename = "fillIdentity")]
    FillIdentity {
        id: String,
        origin: String,
    },
    #[serde(rename = "fillCard")]
    FillCard {
        id: String,
        origin: String,
    },
    #[serde(rename = "passkeyCreate")]
    PasskeyCreate {
        origin: String,
        options: passkey::Create,
    },
    #[serde(rename = "passkeyGet")]
    PasskeyGet {
        origin: String,
        options: passkey::Get,
    },
    Generate {
        length: Option<u16>,
        /// "random" (the default), "words" or "apple".
        style: Option<String>,
        /// For "words": how many, 3 to 10.
        words: Option<u8>,
    },
}

/// What quick unlock is called here, for the popup's button.
const QUICK_UNLOCK_NAME: &str = if cfg!(target_os = "macos") {
    "Touch ID"
} else if cfg!(windows) {
    "Windows Hello"
} else {
    "your login password or fingerprint"
};

/// Start the desktop app, which sits next to this program, on its own: it
/// must outlive this host, which the browser ends after each message.
fn open_app() -> Value {
    let exe = std::env::current_exe().ok().and_then(|p| {
        p.parent().map(|d| {
            d.join(if cfg!(windows) {
                "vault-gui.exe"
            } else {
                "vault-gui"
            })
        })
    });
    let Some(exe) = exe.filter(|p| p.is_file()) else {
        return json!({ "ok": false, "error": "the Secret Vault app was not found next to the browser helper; open it yourself" });
    };
    let mut cmd = std::process::Command::new(exe);
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null());
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
    #[cfg(windows)]
    {
        // DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
        std::os::windows::process::CommandExt::creation_flags(&mut cmd, 0x0000_0008 | 0x0000_0200);
    }
    match cmd.spawn() {
        Ok(_) => json!({ "ok": true }),
        Err(e) => {
            json!({ "ok": false, "error": format!("could not start the Secret Vault app: {e}") })
        }
    }
}

fn id(s: &str) -> Result<[u8; 16], String> {
    parse_id(s).ok_or_else(|| "bad item id".to_string())
}

/// Map one extension message to a daemon request and the reply back to JSON.
pub(crate) fn handle(req: HostRequest, call: &mut dyn FnMut(Request) -> Response) -> Value {
    let request = match req {
        HostRequest::Status => Request::Status,
        HostRequest::Pair => return json!({ "ok": false, "error": "already paired" }),
        HostRequest::Unlock { password } => Request::Unlock {
            method: UnlockMethod::Password { password },
        },
        HostRequest::Lock => Request::Lock,
        HostRequest::QuickUnlock => Request::Unlock {
            method: UnlockMethod::Hello,
        },
        HostRequest::OpenApp => return open_app(),
        HostRequest::Find { origin } => Request::FindForOrigin { origin },
        HostRequest::Fill { id: i, origin } => match id(&i) {
            Ok(id) => Request::GetForFill { id, origin },
            Err(e) => return json!({ "ok": false, "error": e }),
        },
        HostRequest::Totp { id: i, origin } => match id(&i) {
            Ok(id) => Request::TotpForFill { id, origin },
            Err(e) => return json!({ "ok": false, "error": e }),
        },
        HostRequest::Forms { origin } => Request::FormItems { origin },
        HostRequest::Search { query } => Request::SearchForFill { query },
        HostRequest::FillElsewhere { id: i, origin } => match id(&i) {
            Ok(id) => Request::GetForFillElsewhere { id, origin },
            Err(e) => return json!({ "ok": false, "error": e }),
        },
        HostRequest::Save {
            origin,
            title,
            username,
            secret,
        } => Request::SaveLogin {
            origin,
            title,
            username,
            password: secret,
        },
        HostRequest::Check { origin } => Request::CheckPage { origin },
        HostRequest::Reuse { origin, secret } => Request::CheckReuse {
            origin,
            password: secret,
        },
        HostRequest::FillIdentity { id: i, origin } => match id(&i) {
            Ok(id) => Request::IdentityForFill { id, origin },
            Err(e) => return json!({ "ok": false, "error": e }),
        },
        HostRequest::FillCard { id: i, origin } => match id(&i) {
            Ok(id) => Request::CardForFill { id, origin },
            Err(e) => return json!({ "ok": false, "error": e }),
        },
        HostRequest::PasskeyCreate { origin, options } => match passkey::create(origin, options) {
            Ok(r) => r,
            Err(e) => return json!({ "ok": false, "error": e }),
        },
        HostRequest::PasskeyGet { origin, options } => match passkey::get(origin, options) {
            Ok(r) => r,
            Err(e) => return json!({ "ok": false, "error": e }),
        },
        HostRequest::Generate {
            length,
            style,
            words,
        } => Request::GenerateStyled {
            style: match style.as_deref() {
                None | Some("random") => PasswordStyle::Random(GenerateOptions {
                    length: length.unwrap_or(24).clamp(12, 64),
                    ..GenerateOptions::default()
                }),
                Some("words") => match PasswordStyle::three_random_words() {
                    PasswordStyle::Words {
                        separator,
                        capitalize,
                        number_and_symbol,
                        ..
                    } => PasswordStyle::Words {
                        words: words.unwrap_or(3).clamp(3, 10),
                        separator,
                        capitalize,
                        number_and_symbol,
                    },
                    other => other,
                },
                Some("apple") => PasswordStyle::Apple,
                Some(_) => return json!({ "ok": false, "error": "unknown password style" }),
            },
        },
    };
    let response = call(request);
    if let Some(reply) = passkey::reply(&response) {
        return reply;
    }
    match response {
        Response::Ok => json!({ "ok": true }),
        Response::Error(e) => json!({ "ok": false, "error": e }),
        Response::Status(s) => {
            json!({
                "ok": true, "paired": true, "initialized": s.initialized,
                "unlocked": s.unlocked, "passkeysReady": s.passkeys_ready,
                // Quick unlock can open the vault now (it is locked and
                // within its time limit).
                "quickUnlock": s.quick_unlock.until.is_some(),
                "quickUnlockName": QUICK_UNLOCK_NAME,
            })
        }
        Response::Items(items) => json!({
            "ok": true,
            "items": items.iter().map(|i| json!({
                "id": hex(&i.id), "kind": i.kind.name(), "title": i.title,
                "subtitle": i.subtitle, "hasTotp": i.has_totp,
            })).collect::<Vec<_>>(),
        }),
        Response::Item { item, .. } => match (&item.card, &item.identity) {
            (Some(c), _) => json!({ "ok": true, "card": {
                "holder": c.holder, "number": c.number, "expMonth": c.exp_month,
                "expYear": c.exp_year, "cvv": c.cvv,
                "brand": c.brand().map(|b| b.name()),
            }}),
            (_, Some(i)) => json!({ "ok": true, "identity": {
                "honorific": i.honorific, "givenName": i.given_name, "middleName": i.middle_name,
                "familyName": i.family_name, "fullName": i.full_name(), "company": i.company,
                "email": i.email, "phone": i.phone, "address1": i.address1,
                "address2": i.address2, "address3": i.address3, "city": i.city,
                "region": i.region, "postcode": i.postcode, "country": i.country,
            }}),
            _ => json!({ "ok": true, "username": item.username, "password": item.password }),
        },
        Response::Totp { code, remaining } => {
            json!({ "ok": true, "code": code.as_str(), "remaining": remaining })
        }
        Response::Generated(p) => json!({ "ok": true, "password": p.as_str() }),
        Response::ItemSaved { .. } => json!({ "ok": true, "saved": true }),
        Response::PageCheck(w) => json!({ "ok": true, "warning": w.as_ref().map(warning_json) }),
        Response::Reused(site) => json!({ "ok": true, "site": site }),
        _ => json!({ "ok": false, "error": "unexpected response from vaultd" }),
    }
}

/// A page warning as the extension reads it.
fn warning_json(w: &PageWarning) -> Value {
    match w {
        PageWarning::Lookalike {
            saved,
            why,
            also_saved,
        } => {
            json!({ "kind": "lookalike", "saved": saved, "why": why.name(), "alsoSaved": also_saved })
        }
        PageWarning::MixedScript => json!({ "kind": "mixedScript" }),
        PageWarning::IpAddress => json!({ "kind": "ipAddress" }),
        PageWarning::NotHttps => json!({ "kind": "notHttps" }),
    }
}

pub(crate) fn read_message(r: &mut impl Read) -> io::Result<Option<vault_core::SecretVec>> {
    let mut len = [0u8; 4];
    match r.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(None),
        Err(e) => return Err(e),
    }
    let len = u32::from_ne_bytes(len) as usize;
    if len > MAX_IN {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "message too large",
        ));
    }
    let mut buf = vault_core::SecretVec::zeroed(len);
    r.read_exact(&mut buf)?;
    Ok(Some(buf))
}

/// Counts the bytes written to it: the exact size of a JSON encoding.
struct Counter(usize);

impl Write for Counter {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.0 += b.len();
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// `v` as JSON in one exactly sized, wiped buffer: `serde_json::to_vec`
/// grows its `Vec` and leaves copies of passwords in freed memory.
fn to_json(v: &Value) -> io::Result<vault_core::SecretVec> {
    let mut n = Counter(0);
    serde_json::to_writer(&mut n, v)?;
    // Locked where the system allows, and wiped on drop.
    let mut bytes = vault_core::SecretVec::with_capacity(n.0);
    serde_json::to_writer(&mut bytes, v)?;
    debug_assert_eq!(bytes.len(), n.0, "JSON size estimate was wrong");
    Ok(bytes)
}

/// Wipe every string in a reply once it is sent: replies carry passwords
/// and one-time codes, and `Value` does not wipe itself.
fn wipe(v: &mut Value) {
    use zeroize::Zeroize;
    match v {
        Value::String(s) => s.zeroize(),
        Value::Array(a) => a.iter_mut().for_each(wipe),
        Value::Object(o) => o.values_mut().for_each(wipe),
        _ => {}
    }
}

fn write_message(w: &mut impl Write, v: &Value) -> io::Result<()> {
    let bytes = to_json(v)?;
    if bytes.len() > MAX_OUT {
        return write_message(w, &json!({ "ok": false, "error": "response too large" }));
    }
    w.write_all(&(bytes.len() as u32).to_ne_bytes())?;
    w.write_all(&bytes)?;
    w.flush()
}

struct Daemon {
    stream: Option<local::Stream>,
    token: Option<ClientToken>,
}

impl Daemon {
    fn call(&mut self, request: Request) -> Response {
        if self.stream.is_none() {
            match local::client_endpoint().and_then(|p| local::connect(&p)) {
                Ok(s) => self.stream = Some(s),
                Err(_) => return Response::Error("vaultd is not running".into()),
            }
        }
        let s = self.stream.as_mut().expect("connected above");
        let env = Envelope {
            token: self.token.clone(),
            request,
        };
        match write_frame(s, &env).and_then(|()| read_frame(s)) {
            Ok(r) => r,
            Err(e) => {
                self.stream = None;
                Response::Error(format!("lost connection to vaultd: {e}"))
            }
        }
    }
}

fn load_token() -> Option<ClientToken> {
    let b = Zeroizing::new(std::fs::read(token_path()).ok()?);
    Some(Zeroizing::new(b.as_slice().try_into().ok()?))
}

/// Ask vaultd for an autofill token, by its approval window or (with a
/// password) by proving the password, and save it.
fn pair_with(d: &mut Daemon, password: Option<Zeroizing<String>>) -> Result<(), String> {
    let req = Request::Pair {
        client_name: "browser".into(),
        scope: ClientScope::Autofill,
        method: password.map(|password| UnlockMethod::Password { password }),
    };
    match d.call(req) {
        Response::Paired { token } => {
            let p = token_path();
            local::write_private(&p, &token[..]).map_err(|e| format!("{}: {e}", p.display()))?;
            d.token = Some(token);
            Ok(())
        }
        Response::Error(e) => Err(e),
        _ => Err("unexpected response".into()),
    }
}

fn pair(with_password: bool) -> Result<(), String> {
    let mut d = Daemon {
        stream: None,
        token: None,
    };
    match d.call(Request::Status) {
        Response::Status(s) if !s.initialized => {
            return Err("no vault exists yet; run `vault init` first".into());
        }
        Response::Error(e) => return Err(e),
        _ => {}
    }
    let password = if with_password {
        Some(Zeroizing::new(
            rpassword::prompt_password("Vault password: ").map_err(|e| e.to_string())?,
        ))
    } else {
        eprintln!("Approve the request in the window vaultd opens...");
        None
    };
    pair_with(&mut d, password)?;
    println!("Paired the browser host (autofill only).");
    Ok(())
}

fn install(chrome_id: &str, firefox_id: Option<&str>) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let path = exe.to_str().ok_or("executable path is not UTF-8")?;
    let desc = "Secret Vault autofill host";
    let chrome = json!({
        "name": HOST_NAME, "description": desc, "path": path, "type": "stdio",
        "allowed_origins": [format!("chrome-extension://{chrome_id}/")],
    });
    let firefox = firefox_id.map(|fx| {
        json!({
            "name": HOST_NAME, "description": desc, "path": path, "type": "stdio", "allowed_extensions": [fx],
        })
    });
    let write = |file: &std::path::Path, manifest: &Value| -> Result<(), String> {
        if let Some(dir) = file.parent() {
            std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
        }
        let bytes = serde_json::to_vec_pretty(manifest).map_err(|e| e.to_string())?;
        std::fs::write(file, bytes).map_err(|e| format!("{}: {e}", file.display()))?;
        println!("wrote {}", file.display());
        Ok(())
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let (chrome_dirs, firefox_dir) = (
        [
            ".config/google-chrome/NativeMessagingHosts",
            ".config/chromium/NativeMessagingHosts",
            ".config/microsoft-edge/NativeMessagingHosts",
        ],
        ".mozilla/native-messaging-hosts",
    );
    #[cfg(target_os = "macos")]
    let (chrome_dirs, firefox_dir) = (
        [
            "Library/Application Support/Google/Chrome/NativeMessagingHosts",
            "Library/Application Support/Chromium/NativeMessagingHosts",
            "Library/Application Support/Microsoft Edge/NativeMessagingHosts",
        ],
        "Library/Application Support/Mozilla/NativeMessagingHosts",
    );
    #[cfg(unix)]
    {
        let mut targets: Vec<_> = chrome_dirs
            .iter()
            .map(|d| (home(d), chrome.clone()))
            .collect();
        if let Some(fx) = firefox {
            targets.push((home(firefox_dir), fx));
        }
        for (dir, manifest) in targets {
            write(&dir.join(format!("{HOST_NAME}.json")), &manifest)?;
        }
    }
    // Windows finds manifests through the registry, per browser.
    #[cfg(windows)]
    {
        let dir = local::config_dir();
        let chrome_file = dir.join(format!("{HOST_NAME}.json"));
        write(&chrome_file, &chrome)?;
        let mut keys = vec![
            (
                r"Software\Google\Chrome\NativeMessagingHosts",
                chrome_file.clone(),
            ),
            (r"Software\Microsoft\Edge\NativeMessagingHosts", chrome_file),
        ];
        if let Some(fx) = firefox {
            let fx_file = dir.join(format!("{HOST_NAME}.firefox.json"));
            write(&fx_file, &fx)?;
            keys.push((r"Software\Mozilla\NativeMessagingHosts", fx_file));
        }
        for (key, file) in keys {
            let key = format!(r"HKCU\{key}\{HOST_NAME}");
            let ok = std::process::Command::new("reg")
                .args(["add", &key, "/ve", "/t", "REG_SZ", "/f", "/d"])
                .arg(&file)
                .stdout(std::process::Stdio::null())
                .status()
                .map_err(|e| format!("reg: {e}"))?
                .success();
            if !ok {
                return Err(format!("could not set {key}"));
            }
            println!("registered {key}");
        }
    }
    Ok(())
}

fn main() {
    // Before any message is read (vault_ipc::harden).
    vault_ipc::harden::harden_client("vault-native-host");
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.first().map(String::as_str) {
        Some("--version") => {
            println!("vault-native-host {}", vault_ipc::VERSION);
            Ok(())
        }
        Some("--pair") => pair(args.iter().any(|a| a == "--password")),
        Some("--install") => match args.get(1) {
            Some(id) => install(id, args.get(2).map(String::as_str)),
            None => Err(
                "usage: vault-native-host --install CHROME_EXTENSION_ID [FIREFOX_EXTENSION_ID]"
                    .into(),
            ),
        },
        // Started by the browser: argv holds the caller's origin or manifest path.
        _ => serve(),
    };
    if let Err(e) = result {
        eprintln!("vault-native-host: {e}");
        std::process::exit(1);
    }
}

fn serve() -> Result<(), String> {
    let mut d = Daemon {
        stream: None,
        token: load_token(),
    };
    let (mut input, mut output) = (io::stdin().lock(), io::stdout().lock());
    while let Some(msg) = read_message(&mut input).map_err(|e| e.to_string())? {
        let mut reply = match serde_json::from_slice::<HostRequest>(&msg) {
            Ok(HostRequest::Pair) if d.token.is_none() => match pair_with(&mut d, None) {
                Ok(()) => json!({ "ok": true }),
                Err(e) => json!({ "ok": false, "error": e }),
            },
            // Status works unpaired, so the popup can offer to pair.
            Ok(HostRequest::Status) if d.token.is_none() => {
                let mut v = handle(HostRequest::Status, &mut |r| d.call(r));
                v["paired"] = json!(false);
                v
            }
            Ok(_) if d.token.is_none() => {
                json!({ "ok": false, "error": "not paired yet: press Connect in the extension" })
            }
            Ok(req) => handle(req, &mut |r| d.call(r)),
            Err(e) => json!({ "ok": false, "error": format!("bad message: {e}") }),
        };
        let sent = write_message(&mut output, &reply);
        wipe(&mut reply);
        sent.map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn replies_encode_exactly_and_are_wiped() {
        let mut v = json!({ "ok": true, "password": "hunter2", "list": [{ "code": "123456" }] });
        let bytes = to_json(&v).unwrap();
        assert!(bytes.is_locked() || cfg!(not(any(target_os = "linux", windows))));
        assert_eq!(bytes.as_slice(), serde_json::to_vec(&v).unwrap().as_slice());
        wipe(&mut v);
        assert_eq!(v["password"], json!(""));
        assert_eq!(v["list"][0]["code"], json!(""));
    }

    use super::*;
    use vault_core::item::ItemData;

    #[test]
    fn messages_round_trip_and_large_input_is_refused() {
        let mut buf = Vec::new();
        write_message(&mut buf, &json!({ "type": "status" })).unwrap();
        let msg = read_message(&mut buf.as_slice()).unwrap().unwrap();
        assert!(matches!(
            serde_json::from_slice::<HostRequest>(&msg).unwrap(),
            HostRequest::Status
        ));
        assert!(read_message(&mut [].as_slice()).unwrap().is_none());
        let big = ((MAX_IN + 1) as u32).to_ne_bytes();
        assert!(read_message(&mut big.as_slice()).is_err());
    }

    #[test]
    fn fill_passes_the_origin_to_the_daemon() {
        let req: HostRequest = serde_json::from_value(json!({
            "type": "fill", "id": "00112233445566778899aabbccddeeff", "origin": "https://example.com",
        }))
        .unwrap();
        let mut seen = None;
        let out = handle(req, &mut |r| {
            if let Request::GetForFill { id, origin } = r {
                seen = Some((id, origin));
            }
            let mut item = ItemData::default();
            item.username = "u".into();
            item.password = "p".into();
            Response::Item { id: [0; 16], item }
        });
        let (id, origin) = seen.expect("GetForFill was sent");
        assert_eq!(hex(&id), "00112233445566778899aabbccddeeff");
        assert_eq!(origin, "https://example.com");
        assert_eq!(out["username"], "u");
    }

    #[test]
    fn cards_and_identities_go_out_as_their_own_fields() {
        use vault_core::item::{Card, Identity, ItemKind};
        let req: HostRequest = serde_json::from_value(json!({
            "type": "fillCard", "id": "00112233445566778899aabbccddeeff", "origin": "https://shop.example",
        }))
        .unwrap();
        let out = handle(req, &mut |r| {
            assert!(matches!(r, Request::CardForFill { .. }));
            let mut item = ItemData::new(ItemKind::Card, "Travel");
            item.card = Some(Card {
                number: "4111111111111111".into(),
                exp_month: 7,
                exp_year: 2031,
                ..Card::default()
            });
            Response::Item { id: [0; 16], item }
        });
        assert_eq!(out["card"]["number"], "4111111111111111");
        assert_eq!(out["card"]["expMonth"], 7);
        assert_eq!(out["card"]["brand"], "Visa");
        assert!(out.get("password").is_none());

        let req: HostRequest = serde_json::from_value(json!({
            "type": "fillIdentity", "id": "00112233445566778899aabbccddeeff", "origin": "https://shop.example",
        }))
        .unwrap();
        let out = handle(req, &mut |r| {
            assert!(matches!(r, Request::IdentityForFill { .. }));
            let mut item = ItemData::new(ItemKind::Identity, "Home");
            item.identity = Some(Identity {
                given_name: "Alex".into(),
                family_name: "Example".into(),
                ..Identity::default()
            });
            Response::Item { id: [0; 16], item }
        });
        assert_eq!(out["identity"]["fullName"], "Alex Example");

        let req: HostRequest =
            serde_json::from_value(json!({ "type": "forms", "origin": "https://shop.example" }))
                .unwrap();
        handle(req, &mut |r| {
            assert!(matches!(r, Request::FormItems { .. }));
            Response::Items(vec![])
        });
    }

    #[test]
    fn page_checks_and_reuse_checks_go_out_as_plain_answers() {
        use vault_ipc::Lookalike;
        let req: HostRequest = serde_json::from_value(json!({
            "type": "check", "origin": "https://paypa1.com",
        }))
        .unwrap();
        let out = handle(req, &mut |r| {
            let Request::CheckPage { origin } = r else {
                panic!("CheckPage expected")
            };
            assert_eq!(origin, "https://paypa1.com");
            Response::PageCheck(Some(PageWarning::Lookalike {
                saved: "paypal.com".into(),
                why: Lookalike::Confusable,
                also_saved: false,
            }))
        });
        assert_eq!(
            out["warning"],
            json!({ "kind": "lookalike", "saved": "paypal.com", "why": "confusable", "alsoSaved": false })
        );
        let req: HostRequest =
            serde_json::from_value(json!({ "type": "check", "origin": "https://192.0.2.7" }))
                .unwrap();
        let out = handle(req, &mut |_| {
            Response::PageCheck(Some(PageWarning::IpAddress))
        });
        assert_eq!(out["warning"]["kind"], "ipAddress");

        let typed = "x".repeat(12);
        let req: HostRequest = serde_json::from_value(json!({
            "type": "reuse", "origin": "https://evil.example", "secret": typed,
        }))
        .unwrap();
        let out = handle(req, &mut |r| {
            assert!(
                matches!(&r, Request::CheckReuse { password, .. } if password.as_str() == typed)
            );
            Response::Reused(Some("paypal.com".into()))
        });
        assert_eq!(out, json!({ "ok": true, "site": "paypal.com" }));
    }

    #[test]
    fn bad_ids_never_reach_the_daemon() {
        let req: HostRequest =
            serde_json::from_value(json!({ "type": "fill", "id": "nope", "origin": "https://a" }))
                .unwrap();
        let out = handle(req, &mut |_| panic!("must not call vaultd"));
        assert_eq!(out["ok"], false);
    }
}
