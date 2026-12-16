//! `vault send`: a one-time encrypted link (docs/design/secure-send.md).
//! The ciphertext goes to the owner's own sync server; the key is only in
//! the link's `#fragment`, and nothing of it is kept here.

use std::io::Read;

use vault_cloud::flows;
use vault_core::send::{self, Content, Kind, Passphrase};
use vault_ipc::SentField;
use zeroize::Zeroizing;

use crate::cloud::call;
use crate::{Client, die, get, item_id, secret, unix_now};

fn flag(rest: &[String], name: &str) -> Option<String> {
    rest.iter().position(|a| a == name).map(|i| {
        rest.get(i + 1)
            .cloned()
            .unwrap_or_else(|| die(format!("{name} needs a value")))
    })
}

fn has(rest: &[String], name: &str) -> bool {
    rest.iter().any(|a| a == name)
}

/// `90m`, `24h`, `7d`: one hour to seven days.
fn parse_expiry(s: &str) -> u64 {
    let (n, unit) = s.split_at(s.len().saturating_sub(1));
    let secs = match (n.parse::<u64>(), unit) {
        (Ok(n), "m") => n * 60,
        (Ok(n), "h") => n * 3600,
        (Ok(n), "d") => n * 86_400,
        _ => die("--expires takes a number and m, h or d, for example 24h or 7d"),
    };
    if !(3600..=7 * 86_400).contains(&secs) {
        die("--expires must be between 1h and 7d");
    }
    secs
}

fn read_limited(mut r: impl Read) -> Zeroizing<Vec<u8>> {
    let mut v = Zeroizing::new(Vec::new());
    r.by_ref()
        .take(send::MAX_BODY as u64 + 1)
        .read_to_end(&mut v)
        .unwrap_or_else(|e| die(e));
    if v.len() > send::MAX_BODY {
        die("a send holds at most 1 MiB");
    }
    v
}

pub fn send(rest: &[String]) {
    if has(rest, "--list") {
        return list();
    }
    if let Some(id) = flag(rest, "--delete") {
        let mut c = Client::connect();
        flows::send_delete(&mut call(&mut c), &id).unwrap_or_else(|e| die(e));
        println!("Deleted. The link no longer works.");
        return;
    }

    let item = rest.first().filter(|a| !a.starts_with("--")).cloned();
    let field = flag(rest, "--field");
    let text = flag(rest, "--text");
    let file = flag(rest, "--file");
    let sources = [item.is_some(), text.is_some(), file.is_some()];
    if sources.iter().filter(|b| **b).count() != 1 {
        die(
            "give exactly one of ITEM [--field NAME], --text - (read stdin) or --file PATH; see `vault help`",
        );
    }
    let views: u32 = flag(rest, "--views").map_or(1, |v| {
        v.parse()
            .ok()
            .filter(|n| (1..=10).contains(n))
            .unwrap_or_else(|| die("--views is 1 to 10"))
    });
    let secs = flag(rest, "--expires").map_or(24 * 3600, |v| parse_expiry(&v));
    let note = flag(rest, "--note").unwrap_or_default();

    let mut c = Client::connect();
    let mut what = None;

    // What to send; remember whether it is a password (decision 8 of
    // docs/design/README.md: a passphrase by default for passwords).
    let (kind, name, mime, body, is_password): (Kind, String, &str, Zeroizing<Vec<u8>>, bool) =
        if let Some(it) = item {
            let id = item_id(&mut c, &it);
            let data = get(&mut c, id);
            let f = field.clone().unwrap_or_else(|| "password".into());
            let value = match f.as_str() {
                "password" => data.password.clone(),
                "username" => data.username.clone(),
                "notes" => data.notes.clone(),
                other => data
                    .fields
                    .iter()
                    .find(|x| x.name.eq_ignore_ascii_case(other))
                    .map(|x| x.value.clone())
                    .unwrap_or_else(|| die(format!("the item has no field {other}"))),
            };
            if value.is_empty() {
                die("that field is empty");
            }
            what = Some(SentField {
                item: id,
                field: f.clone(),
            });
            (
                Kind::Text,
                String::new(),
                "text/plain",
                Zeroizing::new(value.into_bytes()),
                f == "password",
            )
        } else if let Some(t) = text {
            if t != "-" {
                die("--text - reads the text from stdin (arguments are visible to other programs)");
            }
            (
                Kind::Text,
                String::new(),
                "text/plain",
                read_limited(std::io::stdin()),
                false,
            )
        } else {
            let path = file.expect("checked");
            let f = std::fs::File::open(&path).unwrap_or_else(|e| die(format!("{path}: {e}")));
            let name = std::path::Path::new(&path)
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("file")
                .to_owned();
            (
                Kind::File,
                name,
                "application/octet-stream",
                read_limited(f),
                false,
            )
        };

    let pass = if has(rest, "--own-passphrase") {
        let p = secret("Passphrase for the recipient: ");
        Passphrase::Given(Zeroizing::new(p.to_string()))
    } else if has(rest, "--no-passphrase") {
        Passphrase::None
    } else if has(rest, "--passphrase") || is_password {
        Passphrase::Generate
    } else {
        Passphrase::None
    };

    let made = flows::send_new(
        &mut call(&mut c),
        flows::NewSend {
            content: Content {
                kind,
                name: &name,
                mime,
                body: &body,
            },
            passphrase: pass,
            views,
            seconds: secs,
            note,
            what,
        },
    )
    .unwrap_or_else(|e| die(e));

    println!(
        "Link (works {views} time{}, until {}):",
        if views == 1 { "" } else { "s" },
        until(secs)
    );
    println!("  {}", made.link.as_str());
    if let Some(p) = &made.passphrase {
        println!("Passphrase (give it another way, for example by phone):");
        println!("  {}", p.as_str());
    } else {
        println!("No passphrase: anyone with the whole link can open it.");
    }
    println!(
        "This is shown once and not kept. Delete early with `vault send --list` and `--delete ID`."
    );
    if let Some(w) = made.warning {
        eprintln!("{w}");
    }
}

fn until(secs: u64) -> String {
    if secs.is_multiple_of(86_400) {
        format!("{} day(s) from now", secs / 86_400)
    } else {
        format!("{} hour(s) from now", secs / 3600)
    }
}

fn list() {
    let mut c = Client::connect();
    let list = flows::sent(&mut call(&mut c)).unwrap_or_else(|e| die(e));
    if let Some(e) = &list.error {
        eprintln!("The server could not be asked ({e}); this is what the vault noted.");
    }
    if list.entries.is_empty() {
        println!("No live sends.");
        return;
    }
    println!(
        "{:<24} {:<8} {:<7} {:<11} NOTE",
        "ID", "VIEWS", "WRONG", "EXPIRES IN"
    );
    let now = unix_now();
    for s in list.entries {
        let (views, fails, expires) = match (&s.server, &s.record) {
            (Some(i), _) => (
                if i.opened {
                    "opened".into()
                } else {
                    i.views_left.to_string()
                },
                i.fails.to_string(),
                i.expires,
            ),
            (None, r) => ("?".into(), "?".into(), r.as_ref().map_or(0, |r| r.expires)),
        };
        println!(
            "{:<24} {:<8} {:<7} {:<11} {}{}",
            s.id,
            views,
            fails,
            format!("{}h", expires.saturating_sub(now) / 3600),
            s.record.as_ref().map_or("", |r| r.note.as_str()),
            if s.server.as_ref().is_some_and(|i| i.fails > 0) {
                "   (wrong passphrase tries: consider deleting)"
            } else {
                ""
            }
        );
    }
}
