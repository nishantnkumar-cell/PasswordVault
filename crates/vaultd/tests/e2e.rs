//! End-to-end: a real daemon on a real Unix socket or named pipe, with software stand-ins
//! for the FIDO2 key and the TPM.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use vault_core::KdfCost;
use vault_core::item::{ItemData, UrlEntry};
use vault_core::origin::MatchMode;
use vault_core::totp::TotpConfig;
use vault_ipc::{
    ClientScope, ClientToken, Envelope, GenerateOptions, ImportFormat, Lookalike, PageWarning,
    PasskeyRefusal, Request, Response, Secret, SlotId, UnlockMethod, UserVerification, read_frame,
    write_frame,
};
use vaultd::approve::{
    Approver, Field, PairPrompt, PasskeyAnswer, PasskeyAsk, PasskeyPrompt, Prompt, ReauthFactor,
    ReauthPrompt,
};
use vaultd::daemon::Daemon;
use vaultd::hw::Hardware;
use vaultd::hw::soft::{SoftFido2, SoftPresence, SoftTpm};
use vaultd::server;
use vaultd::store::Store;
use zeroize::Zeroizing;

const PW: &str = "correct horse battery";

fn s(x: &str) -> Secret {
    Zeroizing::new(x.to_owned())
}

fn soft_hw() -> Hardware {
    Hardware {
        fido2: Some(Box::new(SoftFido2 {
            device_secret: [9; 32],
            pin: "4321".into(),
            counter: Mutex::new(0),
        })),
        tpm: Some(Box::new(SoftTpm {
            device_key: [5; 32],
        })),
        presence: None,
    }
}

/// A socket in the test's directory, or a uniquely named pipe on Windows.
fn endpoint(dir: &Path) -> std::path::PathBuf {
    #[cfg(unix)]
    return dir.join("run/vaultd.sock");
    #[cfg(windows)]
    {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let _ = dir;
        let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        format!(r"\\.\pipe\vaultd-test-{}-{n}", std::process::id()).into()
    }
}

/// Some user other than the one running the tests.
fn other_user() -> server::Owner {
    #[cfg(unix)]
    return server::current_user() + 1;
    // LocalSystem, S-1-5-18.
    #[cfg(windows)]
    return vec![1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0];
}

fn start(dir: &Path, owner: server::Owner, idle: Duration) -> std::path::PathBuf {
    start_daemon(dir, owner, idle).0
}

fn start_daemon(
    dir: &Path,
    owner: server::Owner,
    idle: Duration,
) -> (std::path::PathBuf, server::Shared) {
    start_daemon_with(dir, owner, idle, soft_hw())
}

fn start_daemon_with(
    dir: &Path,
    owner: server::Owner,
    idle: Duration,
    hw: Hardware,
) -> (std::path::PathBuf, server::Shared) {
    let store = Store::open(dir.join("data/vault.svault"), dir.join("state")).unwrap();
    let d = Arc::new(Mutex::new(Daemon::new(store, hw, KdfCost::MINIMUM, idle)));
    let sock = endpoint(dir);
    let l = server::bind(&sock, false).unwrap();
    let d2 = d.clone();
    std::thread::spawn(move || {
        server::serve(l, owner, move |c, pid| {
            let _ = server::connection(c, &d2, pid);
        })
    });
    let d3 = d.clone();
    std::thread::spawn(move || server::idle_locker(d3));
    (sock, d)
}

struct C {
    s: vault_ipc::local::Stream,
    token: Option<ClientToken>,
}

impl C {
    fn new(sock: &Path) -> C {
        C {
            s: vault_ipc::local::connect(sock).unwrap(),
            token: None,
        }
    }
    fn call(&mut self, request: Request) -> Response {
        write_frame(
            &mut self.s,
            &Envelope {
                token: self.token.clone(),
                request,
            },
        )
        .unwrap();
        read_frame(&mut self.s).unwrap()
    }
    fn ok(&mut self, request: Request) -> Response {
        match self.call(request) {
            Response::Error(m) => panic!("unexpected error: {m}"),
            r => r,
        }
    }
    fn err(&mut self, request: Request) -> String {
        match self.call(request) {
            Response::Error(m) => m,
            _ => panic!("expected an error"),
        }
    }
}

fn pw() -> UnlockMethod {
    UnlockMethod::Password { password: s(PW) }
}

fn login(title: &str, url: &str) -> ItemData {
    let mut it = ItemData::default();
    it.title = title.into();
    it.username = "test-user".into();
    it.password = "x".repeat(18);
    it.urls = vec![UrlEntry {
        url: url.into(),
        mode: MatchMode::Origin,
        allow_http: false,
    }];
    it.totp = Some(TotpConfig::from_base32("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap());
    it
}

fn status(c: &mut C) -> vault_ipc::StatusInfo {
    match c.ok(Request::Status) {
        Response::Status(s) => s,
        _ => unreachable!(),
    }
}

#[test]
fn full_lifecycle() {
    let dir = tempfile::tempdir().unwrap();
    let sock = start(dir.path(), server::current_user(), Duration::from_secs(600));
    let mut c = C::new(&sock);

    // Init: password + recovery, returns a token, leaves the vault unlocked.
    assert!(!status(&mut c).initialized);
    assert!(
        c.err(Request::Init {
            password: s("short"),
            client_name: "t".into()
        })
        .contains("8 characters")
    );
    // Long enough but easy to guess: refused for a password-only slot.
    assert!(
        c.err(Request::Init {
            password: s("password123"),
            client_name: "t".into()
        })
        .contains("too easy to guess")
    );
    let Response::Initialized {
        recovery_code,
        token,
    } = c.ok(Request::Init {
        password: s(PW),
        client_name: "cli".into(),
    })
    else {
        panic!()
    };
    assert!(
        c.err(Request::Init {
            password: s(PW),
            client_name: "t".into()
        })
        .contains("already exists")
    );
    assert!(c.err(Request::ListItems).contains("not paired"));
    c.token = Some(token.clone());
    assert!(status(&mut c).unlocked);

    // Items.
    let Response::ItemSaved { id } = c.ok(Request::PutItem {
        id: None,
        item: login("Example", "https://example.com"),
    }) else {
        panic!()
    };
    c.ok(Request::PutItem {
        id: None,
        item: login("Other", "https://other.org"),
    });
    let Response::Items(all) = c.ok(Request::ListItems) else {
        panic!()
    };
    assert_eq!(
        all.iter().map(|i| i.title.as_str()).collect::<Vec<_>>(),
        ["Example", "Other"]
    );
    let Response::Item { item, .. } = c.ok(Request::GetItem { id }) else {
        panic!()
    };
    assert_eq!(item.password, "x".repeat(18));
    assert!(item.created > 0);
    let Response::Items(found) = c.ok(Request::FindForOrigin {
        origin: "https://example.com".into(),
    }) else {
        panic!()
    };
    assert_eq!(found.len(), 1);
    let Response::Items(found) = c.ok(Request::FindForOrigin {
        origin: "https://example.com.evil.net".into(),
    }) else {
        panic!()
    };
    assert!(found.is_empty());
    let Response::Totp { code, .. } = c.ok(Request::Totp { id }) else {
        panic!()
    };
    assert_eq!(code.len(), 6);
    let Response::Generated(g) = c.ok(Request::Generate {
        options: GenerateOptions {
            length: 30,
            symbols: false,
            avoid_ambiguous: true,
        },
    }) else {
        panic!()
    };
    assert_eq!(g.chars().count(), 30);

    // Hardware slots.
    let Response::SlotAdded { id: fido_slot, .. } = c.ok(Request::AddFido2Slot {
        password: s(PW),
        pin: Some(s("4321")),
        require_uv: true,
        label: "blue key".into(),
    }) else {
        panic!()
    };
    let Response::SlotAdded { id: tpm_slot, .. } = c.ok(Request::AddTpmSlot {
        password: s(PW),
        pin: Some(s("2468")),
        bind_pcr7: false,
        label: "laptop".into(),
    }) else {
        panic!()
    };
    let Response::Slots(slots) = c.ok(Request::ListSlots) else {
        panic!()
    };
    let kinds: Vec<_> = slots.iter().map(|s| s.kind.as_str()).collect();
    assert_eq!(kinds, ["password", "recovery", "fido2", "tpm"]);
    assert_eq!(slots[2].label, "blue key");
    // Only the password-only slot is flagged: it opens the vault without the
    // key or the TPM, now that hardware slots exist.
    assert!(
        slots[0]
            .warning
            .as_deref()
            .is_some_and(|w| w.contains("without your security key"))
    );
    assert!(slots[1..].iter().all(|s| s.warning.is_none()));

    // Lock, then unlock with each factor.
    c.ok(Request::Lock);
    assert!(c.err(Request::ListItems).contains("locked"));
    assert!(
        c.err(Request::Unlock {
            method: UnlockMethod::Password {
                password: s("wrong password")
            }
        })
        .contains("wrong")
    );
    c.ok(Request::Unlock { method: pw() });
    c.ok(Request::Lock);
    assert!(
        c.err(Request::Unlock {
            method: UnlockMethod::Fido2 {
                password: s(PW),
                pin: Some(s("0000"))
            }
        })
        .contains("PIN")
    );
    c.ok(Request::Unlock {
        method: UnlockMethod::Fido2 {
            password: s(PW),
            pin: Some(s("4321")),
        },
    });
    c.ok(Request::Lock);
    assert!(
        c.err(Request::Unlock {
            method: UnlockMethod::Tpm {
                password: s(PW),
                pin: Some(s("1111"))
            }
        })
        .contains("TPM")
    );
    c.ok(Request::Unlock {
        method: UnlockMethod::Tpm {
            password: s(PW),
            pin: Some(s("2468")),
        },
    });
    c.ok(Request::Lock);
    c.ok(Request::Unlock {
        method: UnlockMethod::Recovery {
            code: s(&recovery_code.to_lowercase()),
        },
    });

    // An autofill client can fill only matching sites and cannot list or export.
    let mut a = C::new(&sock);
    let Response::Paired { token: at } = a.ok(Request::Pair {
        client_name: "browser".into(),
        scope: ClientScope::Autofill,
        method: Some(pw()),
    }) else {
        panic!()
    };
    a.token = Some(at);
    assert!(a.err(Request::ListItems).contains("autofill"));
    assert!(a.err(Request::GetItem { id }).contains("autofill"));
    assert!(a.err(Request::Devices).contains("autofill"));
    assert!(
        a.err(Request::DeviceRename { name: "x".into() })
            .contains("autofill")
    );
    // Health is for full clients only: it names every login.
    assert!(a.err(Request::Health).contains("autofill"));
    // So is the list of secure sends.
    assert!(a.err(Request::Sends).contains("autofill"));
    // Full clients keep it in the vault: long notes are cut, expired records
    // are not kept, and a removed one is gone.
    let far = u64::MAX;
    let sent = |send_id: &str, expires: u64| vault_ipc::SentSend {
        send_id: send_id.repeat(22),
        created: 1,
        expires,
        views: 1,
        note: "n".repeat(500),
        what: None,
    };
    c.ok(Request::SendsUpdate {
        add: vec![sent("a", far), sent("b", 2), sent("c", far)],
        remove: Vec::new(),
    });
    c.ok(Request::SendsUpdate {
        add: Vec::new(),
        remove: vec!["a".repeat(22)],
    });
    let Response::Sends(list) = c.ok(Request::Sends) else {
        panic!("expected Sends")
    };
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].send_id, "c".repeat(22));
    assert_eq!(list[0].note.len(), 128);
    assert!(
        a.err(Request::GetForFill {
            id,
            origin: "https://evil.example".into()
        })
        .contains("not bound")
    );
    assert!(
        a.err(Request::GetForFill {
            id,
            origin: "http://example.com".into()
        })
        .contains("not bound")
    );
    let Response::Item { item, .. } = a.ok(Request::GetForFill {
        id,
        origin: "https://example.com".into(),
    }) else {
        panic!()
    };
    assert_eq!(item.username, "test-user");
    a.ok(Request::TotpForFill {
        id,
        origin: "https://example.com".into(),
    });

    // Import.
    let csv = "name,url,username,password\nGitHub,https://github.com,me,pw1\n,https://news.ycombinator.com,me,pw2\n";
    let Response::Imported { added: n, .. } = c.ok(Request::Import {
        format: ImportFormat::BrowserCsv,
        data: s(csv),
    }) else {
        panic!()
    };
    assert_eq!(n, 2);
    // Importing the same file again adds nothing.
    let Response::Imported {
        added, duplicates, ..
    } = c.ok(Request::Import {
        format: ImportFormat::BrowserCsv,
        data: s(csv),
    })
    else {
        panic!()
    };
    assert_eq!((added, duplicates), (0, 2));

    // Revoke: keep password + FIDO2; TPM and recovery go, and recovery no longer unlocks.
    let pw_slot: SlotId = slots[0].id;
    let keep = vec![
        (pw_slot, pw()),
        (
            fido_slot,
            UnlockMethod::Fido2 {
                password: s(PW),
                pin: Some(s("4321")),
            },
        ),
    ];
    let Response::Revoked { removed, .. } = c.ok(Request::Revoke { keep }) else {
        panic!()
    };
    assert_eq!(removed.len(), 2);
    assert!(removed.contains(&tpm_slot));
    c.ok(Request::Lock);
    assert!(
        c.err(Request::Unlock {
            method: UnlockMethod::Recovery {
                code: recovery_code.clone()
            }
        })
        .contains("no slot")
    );
    c.ok(Request::Unlock { method: pw() });
    let Response::Items(all) = c.ok(Request::ListItems) else {
        panic!()
    };
    assert_eq!(all.len(), 4);

    // Rollback: restore an older file; unlocking works but writes are refused.
    let file = dir.path().join("data/vault.svault");
    let old = std::fs::read(&file).unwrap();
    c.ok(Request::DeleteItem { id });
    std::fs::write(&file, &old).unwrap();
    c.ok(Request::Lock);
    c.ok(Request::Unlock { method: pw() });
    assert!(status(&mut c).rollback_detected);
    assert!(c.err(Request::DeleteItem { id }).contains("rollback"));
}

/// A Windows TPM across versions: while `old` is set it makes slots the way
/// early versions did (`VWTPM1`), else sealed ones (`VWTPM2`). It would
/// unseal either if the daemon let it.
struct WindowsTpm {
    soft: SoftTpm,
    old: Arc<std::sync::atomic::AtomicBool>,
}

impl vaultd::hw::Tpm for WindowsTpm {
    fn seal(&self, secret: &[u8; 32], pin: Option<&str>, pcr7: bool) -> Result<Vec<u8>, String> {
        let old = self.old.load(std::sync::atomic::Ordering::SeqCst);
        let mut blob = if old {
            vaultd::hw::WIN_TPM_MAGIC
        } else {
            vaultd::hw::WIN_TPM_SEALED
        }
        .to_vec();
        blob.extend(self.soft.seal(secret, pin, pcr7)?);
        Ok(blob)
    }

    fn unseal(
        &self,
        blob: &[u8],
        pin: Option<&str>,
        pcr7: bool,
    ) -> Result<vault_core::HwKey, String> {
        let rest = blob
            .strip_prefix(vaultd::hw::WIN_TPM_MAGIC)
            .or_else(|| blob.strip_prefix(vaultd::hw::WIN_TPM_SEALED))
            .ok_or("not a Windows blob")?;
        self.soft.unseal(rest, pin, pcr7)
    }
}

/// A daemon with a [`WindowsTpm`], an initialized vault and a `VWTPM1` slot.
fn with_old_windows_slot(dir: &Path) -> (C, SlotId, Arc<std::sync::atomic::AtomicBool>) {
    let old = Arc::new(std::sync::atomic::AtomicBool::new(true));
    let hw = Hardware {
        fido2: None,
        tpm: Some(Box::new(WindowsTpm {
            soft: SoftTpm {
                device_key: [5; 32],
            },
            old: old.clone(),
        })),
        presence: None,
    };
    let (sock, _) = start_daemon_with(dir, server::current_user(), Duration::from_secs(600), hw);
    let mut c = C::new(&sock);
    init(&mut c);
    let Response::SlotAdded { id, .. } = c.ok(Request::AddTpmSlot {
        password: s(PW),
        pin: None,
        bind_pcr7: false,
        label: String::new(),
    }) else {
        panic!()
    };
    (c, id, old)
}

fn tpm_unlock() -> UnlockMethod {
    UnlockMethod::Tpm {
        password: s(PW),
        pin: None,
    }
}

#[test]
fn old_windows_tpm_slot_is_kept_but_no_longer_unlocks() {
    let dir = tempfile::tempdir().unwrap();
    let (mut c, old, _) = with_old_windows_slot(dir.path());
    let Response::Slots(slots) = c.ok(Request::ListSlots) else {
        panic!()
    };
    let slot = slots.iter().find(|s| s.id == old).unwrap();
    assert_eq!(slot.kind, "tpm");
    assert_eq!(slot.warning.as_deref(), Some(vaultd::hw::OLD_WIN_TPM_SLOT));

    // The old slot refuses, plainly, and that is not a wrong guess.
    c.ok(Request::Lock);
    for _ in 0..6 {
        let err = c.err(Request::Unlock {
            method: tpm_unlock(),
        });
        assert!(err.contains("old Windows Hello slot"), "{err}");
        assert!(err.contains("master password"), "{err}");
    }
    // The master password still opens the vault, and the slot can go.
    c.ok(Request::Unlock { method: pw() });
    c.ok(Request::RemoveSlot { slot: old });
    let Response::Slots(slots) = c.ok(Request::ListSlots) else {
        panic!()
    };
    assert!(slots.iter().all(|s| s.id != old && s.warning.is_none()));
}

#[test]
fn a_new_windows_tpm_slot_works_next_to_an_old_one_and_revoke_drops_the_old() {
    let dir = tempfile::tempdir().unwrap();
    let (mut c, old, era) = with_old_windows_slot(dir.path());
    era.store(false, std::sync::atomic::Ordering::SeqCst);
    let Response::SlotAdded { id: new, .. } = c.ok(Request::AddTpmSlot {
        password: s(PW),
        pin: None,
        bind_pcr7: false,
        label: "new".into(),
    }) else {
        panic!()
    };
    let Response::Slots(slots) = c.ok(Request::ListSlots) else {
        panic!()
    };
    let warning = |id| slots.iter().find(|s| s.id == id).unwrap().warning.clone();
    assert!(warning(old).is_some());
    assert!(warning(new).is_none());
    let pw_slot = slots.iter().find(|s| s.kind == "password").unwrap().id;

    // Unlocking with the TPM skips the old slot and opens with the new one.
    c.ok(Request::Lock);
    c.ok(Request::Unlock {
        method: tpm_unlock(),
    });

    // A revoke can't keep the old slot, and says it removed it.
    let err = c.err(Request::Revoke {
        keep: vec![(pw_slot, pw()), (old, tpm_unlock())],
    });
    assert!(err.contains("can't be kept"), "{err}");
    let Response::Revoked {
        removed,
        old_windows_removed,
    } = c.ok(Request::Revoke {
        keep: vec![(pw_slot, pw()), (new, tpm_unlock())],
    })
    else {
        panic!()
    };
    assert!(removed.contains(&old) && !removed.contains(&new));
    assert_eq!(old_windows_removed, [old]);
    c.ok(Request::Lock);
    c.ok(Request::Unlock {
        method: tpm_unlock(),
    });
}

#[test]
fn rate_limits_failed_unlocks() {
    let dir = tempfile::tempdir().unwrap();
    let sock = start(dir.path(), server::current_user(), Duration::from_secs(600));
    let mut c = C::new(&sock);
    let Response::Initialized { token, .. } = c.ok(Request::Init {
        password: s(PW),
        client_name: "cli".into(),
    }) else {
        panic!()
    };
    c.token = Some(token);
    let bad = || Request::Unlock {
        method: UnlockMethod::Password {
            password: s("not the password"),
        },
    };
    for _ in 0..4 {
        assert!(c.err(bad()).contains("wrong"));
    }
    assert!(c.err(Request::Unlock { method: pw() }).contains("too many"));
}

#[test]
fn opening_after_a_long_idle_time_starts_a_new_one() {
    let dir = tempfile::tempdir().unwrap();
    // 3 s, as in `locks_when_idle`. The daemon waits longer than that before
    // anyone uses it, as it does when it started with the computer.
    let sock = start(dir.path(), server::current_user(), Duration::from_secs(3));
    let mut c = C::new(&sock);
    let wait_past_the_timeout = || std::thread::sleep(Duration::from_millis(4500));
    // The idle check runs once a second.
    let wait_for_a_check = || std::thread::sleep(Duration::from_millis(1300));

    // Creating the vault leaves it open: the recovery code is still on screen.
    wait_past_the_timeout();
    let Response::Initialized { token, .. } = c.ok(Request::Init {
        password: s(PW),
        client_name: "app".into(),
    }) else {
        panic!()
    };
    c.token = Some(token);
    wait_for_a_check();
    assert!(status(&mut c).unlocked, "locked just after creating");

    // So does pairing a new client with the password.
    c.ok(Request::Lock);
    wait_past_the_timeout();
    c.token = None;
    let Response::Paired { token } = c.ok(Request::Pair {
        client_name: "cli".into(),
        scope: ClientScope::Full,
        method: Some(UnlockMethod::Password { password: s(PW) }),
    }) else {
        panic!()
    };
    c.token = Some(token);
    wait_for_a_check();
    assert!(status(&mut c).unlocked, "locked just after pairing");
}

#[test]
fn locks_when_idle() {
    let dir = tempfile::tempdir().unwrap();
    // 3 s, not 1: a slow Windows runner can take over a second to answer
    // Init, and the vault was then already locked at the first check.
    let sock = start(dir.path(), server::current_user(), Duration::from_secs(3));
    let mut c = C::new(&sock);
    let Response::Initialized { token, .. } = c.ok(Request::Init {
        password: s(PW),
        client_name: "cli".into(),
    }) else {
        panic!()
    };
    c.token = Some(token);
    assert!(status(&mut c).unlocked);
    std::thread::sleep(Duration::from_millis(4500));
    assert!(!status(&mut c).unlocked);
}

#[test]
fn refuses_other_users() {
    let dir = tempfile::tempdir().unwrap();
    let sock = start(dir.path(), other_user(), Duration::from_secs(600));
    assert!(C::new(&sock).err(Request::Status).contains("another user"));
}

#[test]
fn one_daemon_per_state_dir() {
    let dir = tempfile::tempdir().unwrap();
    let _a = Store::open(dir.path().join("v"), dir.path().join("state")).unwrap();
    assert!(Store::open(dir.path().join("v"), dir.path().join("state")).is_err());
}

/// A vault moved to the system service (vault-setup-user) brings its cloud
/// folder along; vaultd then syncs with the copy there, not the old one in
/// the person's home.
#[test]
fn cloud_sync_follows_a_moved_vault() {
    let dir = tempfile::tempdir().unwrap();
    let old = dir
        .path()
        .join("home/.local/share/vault/cloud/vault.svault");
    let open = |dir: &Path| Store::open(dir.join("data/vault.svault"), dir.join("state")).unwrap();
    let daemon =
        |store: Store| Daemon::new(store, soft_hw(), KdfCost::MINIMUM, Duration::from_secs(60));

    // The cloud folder did not come along: the path stays as it was.
    let store = open(dir.path());
    store.set_sync_path(Some(&old)).unwrap();
    drop(daemon(store));
    assert_eq!(open(dir.path()).sync_path(), Some(old.clone()));

    // It did: sync moves to the folder next to the vault.
    let cloud = dir.path().join("data/cloud");
    std::fs::create_dir_all(&cloud).unwrap();
    std::fs::write(cloud.join(vault_ipc::CLOUD_DEVICE_FILE), "device").unwrap();
    drop(daemon(open(dir.path())));
    assert_eq!(
        open(dir.path()).sync_path(),
        Some(cloud.join(vault_ipc::CLOUD_COPY_FILE))
    );

    // A folder-sync path (OneDrive and the like) is never touched.
    let folder = dir.path().join("OneDrive/vault.svault");
    let store = open(dir.path());
    store.set_sync_path(Some(&folder)).unwrap();
    drop(daemon(store));
    assert_eq!(open(dir.path()).sync_path(), Some(folder));
}

fn pair_request(name: &str) -> Request {
    Request::Pair {
        client_name: name.into(),
        scope: ClientScope::Autofill,
        method: None,
    }
}

#[test]
fn pairs_through_the_daemons_own_prompt() {
    let dir = tempfile::tempdir().unwrap();
    let (sock, d) = start_daemon(dir.path(), server::current_user(), Duration::from_secs(600));
    let mut c = C::new(&sock);
    assert!(c.err(pair_request("early")).contains("no vault"));
    let Response::Initialized { token, .. } = c.ok(Request::Init {
        password: s(PW),
        client_name: "cli".into(),
    }) else {
        panic!()
    };
    c.token = Some(token);
    assert!(
        C::new(&sock)
            .err(pair_request("x"))
            .contains("cannot show an approval prompt")
    );

    // The user's answers: allow everything except "deny"; "slow" takes a while.
    let seen = Arc::new(Mutex::new(Vec::<PairPrompt>::new()));
    let log = seen.clone();
    d.lock()
        .unwrap()
        .set_approver(Arc::new(move |p: &Prompt| -> Result<bool, String> {
            let Prompt::Pair(p) = p else {
                return Ok(false);
            };
            log.lock().unwrap().push(p.clone());
            if p.client_name == "slow" {
                std::thread::sleep(Duration::from_millis(800));
            }
            Ok(p.client_name != "deny")
        }));

    // One prompt at a time, and the daemon keeps serving while it is open.
    let slow_sock = sock.clone();
    let slow = std::thread::spawn(move || C::new(&slow_sock).call(pair_request("slow")));
    std::thread::sleep(Duration::from_millis(300));
    assert!(
        C::new(&sock)
            .err(pair_request("second"))
            .contains("another request is waiting")
    );
    assert!(status(&mut c).unlocked);
    let Response::Paired { token } = slow.join().unwrap() else {
        panic!("slow pairing failed")
    };

    // The approved client got exactly the scope it asked for.
    let mut a = C::new(&sock);
    a.token = Some(token);
    a.ok(Request::FindForOrigin {
        origin: "https://example.com".into(),
    });
    assert!(a.err(Request::ListItems).contains("autofill"));

    // The prompt names the program that connected, and a cleaned-up name.
    let mut b = C::new(&sock);
    b.ok(pair_request("  my\nbrowser "));
    {
        let seen = seen.lock().unwrap();
        let last = seen.last().unwrap();
        assert_eq!(last.client_name, "mybrowser");
        assert_eq!(last.scope, ClientScope::Autofill);
        #[cfg(any(target_os = "linux", windows))]
        assert_eq!(
            last.program
                .as_deref()
                .and_then(|p| std::path::Path::new(p).file_name()),
            std::env::current_exe().unwrap().file_name()
        );
    }

    // A decline is final and holds off the next prompt for a while.
    assert!(C::new(&sock).err(pair_request("deny")).contains("declined"));
    assert!(
        C::new(&sock)
            .err(pair_request("again"))
            .contains("just declined")
    );
    assert_eq!(seen.lock().unwrap().len(), 3);
}

#[test]
fn cards_and_identities_fill_only_with_https_and_the_users_ok() {
    use vault_core::item::{Card, Identity, ItemKind};
    let dir = tempfile::tempdir().unwrap();
    let (sock, d) = start_daemon(dir.path(), server::current_user(), Duration::from_secs(600));
    let mut c = C::new(&sock);
    let Response::Initialized { token, .. } = c.ok(Request::Init {
        password: s(PW),
        client_name: "cli".into(),
    }) else {
        panic!()
    };
    c.token = Some(token);

    // A card saved with stray login fields and spaces in the number comes
    // back cleaned up.
    let mut card = ItemData::new(ItemKind::Card, "Travel");
    card.password = "x".repeat(10);
    card.notes = "private".into();
    card.card = Some(Card {
        holder: "A Person".into(),
        number: "4111 1111 1111 1111".into(),
        exp_month: 7,
        exp_year: 2031,
        cvv: "123".into(),
        pin: "9999".into(),
    });
    let Response::ItemSaved { id: card_id } = c.ok(Request::PutItem {
        id: None,
        item: card,
    }) else {
        panic!()
    };
    let Response::Item { item, .. } = c.ok(Request::GetItem { id: card_id }) else {
        panic!()
    };
    assert!(item.password.is_empty());
    assert_eq!(item.card.as_ref().unwrap().number, "4111111111111111");

    let mut home = ItemData::new(ItemKind::Identity, "Home");
    home.identity = Some(Identity {
        given_name: "Alex".into(),
        family_name: "Example".into(),
        postcode: "N1".into(),
        ..Identity::default()
    });
    home.notes = "private".into();
    let Response::ItemSaved { id: home_id } = c.ok(Request::PutItem {
        id: None,
        item: home,
    }) else {
        panic!()
    };
    let Response::ItemSaved { id: login_id } = c.ok(Request::PutItem {
        id: None,
        item: login("Shop", "https://shop.example"),
    }) else {
        panic!()
    };

    // Listings carry the kind and a subtitle without the card number.
    let Response::Items(all) = c.ok(Request::ListItems) else {
        panic!()
    };
    let travel = all.iter().find(|i| i.id == card_id).unwrap();
    assert_eq!(travel.kind, ItemKind::Card);
    assert!(travel.subtitle.ends_with("1111") && !travel.subtitle.contains("41111"));

    // The browser, paired for autofill only.
    let Response::Paired { token } = C::new(&sock).ok(Request::Pair {
        client_name: "browser".into(),
        scope: ClientScope::Autofill,
        method: Some(pw()),
    }) else {
        panic!()
    };
    let mut b = C::new(&sock);
    b.token = Some(token);
    let shop = "https://shop.example".to_owned();

    // Cards and identities are offered on any https page, never on http, and
    // never through the login lookups.
    let Response::Items(forms) = b.ok(Request::FormItems {
        origin: shop.clone(),
    }) else {
        panic!()
    };
    let mut ids: Vec<_> = forms.iter().map(|i| i.id).collect();
    ids.sort();
    let mut want = vec![card_id, home_id];
    want.sort();
    assert_eq!(ids, want);
    assert!(
        b.err(Request::FormItems {
            origin: "http://shop.example".into()
        })
        .contains("https")
    );
    let Response::Items(logins) = b.ok(Request::FindForOrigin {
        origin: shop.clone(),
    }) else {
        panic!()
    };
    assert_eq!(logins.len(), 1);
    assert_eq!(logins[0].id, login_id);
    assert!(
        b.err(Request::GetForFill {
            id: card_id,
            origin: shop.clone()
        })
        .contains("not bound")
    );

    // An identity fills without a prompt, and without its notes.
    let Response::Item { item, .. } = b.ok(Request::IdentityForFill {
        id: home_id,
        origin: shop.clone(),
    }) else {
        panic!()
    };
    assert_eq!(item.identity.as_ref().unwrap().postcode, "N1");
    assert!(item.notes.is_empty());
    assert!(
        b.err(Request::IdentityForFill {
            id: card_id,
            origin: shop.clone()
        })
        .contains("not an identity")
    );

    // A card needs the daemon's own window; without one it is refused.
    let card_req = |origin: &str| Request::CardForFill {
        id: card_id,
        origin: origin.into(),
    };
    assert!(b.err(card_req(&shop)).contains("confirmation window"));

    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let answer = Arc::new(Mutex::new(true));
    let a2 = answer.clone();
    d.lock()
        .unwrap()
        .set_approver(Arc::new(move |p: &Prompt| -> Result<bool, String> {
            let Prompt::FillCard(p) = p else {
                return Ok(false);
            };
            log.lock().unwrap().push(p.clone());
            Ok(*a2.lock().unwrap())
        }));
    let Response::Item { item, .. } = b.ok(card_req(&shop)) else {
        panic!()
    };
    let got = item.card.as_ref().unwrap();
    assert_eq!(
        (got.number.as_str(), got.cvv.as_str()),
        ("4111111111111111", "123")
    );
    assert!(item.notes.is_empty());
    {
        let seen = seen.lock().unwrap();
        assert_eq!(seen[0].origin, shop);
        assert_eq!(seen[0].client_name, "browser");
        assert!(seen[0].card.contains("Travel") && seen[0].card.contains("1111"));
        assert!(!seen[0].card.contains("41111"));
    }

    // Declined: nothing is released, and the next prompt waits a while.
    *answer.lock().unwrap() = false;
    assert!(b.err(card_req(&shop)).contains("declined"));
    assert!(b.err(card_req(&shop)).contains("just declined"));
    assert_eq!(seen.lock().unwrap().len(), 2);

    // Never on http, never for a non-card, and never without a token.
    assert!(b.err(card_req("http://shop.example")).contains("https"));
    assert!(
        b.err(Request::CardForFill {
            id: home_id,
            origin: shop.clone()
        })
        .contains("not a card")
    );
    assert!(C::new(&sock).err(card_req(&shop)).contains("not paired"));
    assert_eq!(seen.lock().unwrap().len(), 2);
}

fn titles(c: &mut C) -> Vec<String> {
    let Response::Items(items) = c.ok(Request::ListItems) else {
        unreachable!()
    };
    let mut t: Vec<_> = items.into_iter().map(|i| i.title).collect();
    t.sort();
    t
}

fn set_sync(c: &mut C, path: Option<&Path>) -> vault_ipc::StatusInfo {
    match c.ok(Request::SetSync {
        path: path.map(|p| p.display().to_string()),
    }) {
        Response::Status(s) => s,
        _ => unreachable!(),
    }
}

fn sync_now(c: &mut C) -> vault_ipc::SyncInfo {
    match c.ok(Request::SyncNow) {
        Response::Status(s) => s.sync.unwrap(),
        _ => unreachable!(),
    }
}

/// Sync `writer` and then `reader` until `done` holds for `reader`.
///
/// Each daemon also syncs in the background, and two can write the folder's
/// copy at once: the later write drops what the other just put there. The
/// writer still has it and puts it back at its next sync.
fn converge(writer: &mut C, reader: &mut C, mut done: impl FnMut(&mut C) -> bool) {
    for _ in 0..10 {
        sync_now(writer);
        assert_eq!(sync_now(reader).error, None);
        if done(reader) {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("the two devices did not converge");
}

fn put(c: &mut C, id: Option<vault_ipc::ItemId>, title: &str) -> vault_ipc::ItemId {
    match c.ok(Request::PutItem {
        id,
        item: ItemData::new(vault_core::item::ItemKind::Note, title),
    }) {
        Response::ItemSaved { id } => id,
        _ => unreachable!(),
    }
}

/// Only a website's request makes a passkey: a client cannot type one in, or
/// turn another item into one.
#[test]
fn a_client_cannot_make_a_passkey_by_hand() {
    use vault_core::item::ItemKind;
    let dir = tempfile::tempdir().unwrap();
    let long = Duration::from_secs(600);
    let mut c = C::new(&start(dir.path(), server::current_user(), long));
    init(&mut c);
    let passkey = || ItemData::new(ItemKind::Passkey, "example.com");
    let new = c.err(Request::PutItem {
        id: None,
        item: passkey(),
    });
    assert!(new.contains("a website makes a passkey"), "{new}");
    let note = put(&mut c, None, "A note");
    let changed = c.err(Request::PutItem {
        id: Some(note),
        item: passkey(),
    });
    assert!(changed.contains("cannot become another kind"), "{changed}");
}

/// An approval window for passkeys that answers as scripted and records what
/// it was asked.
#[derive(Default)]
struct Window {
    answers: Mutex<Vec<PasskeyAnswer>>,
    asked: Mutex<Vec<PasskeyPrompt>>,
}

impl Approver for Window {
    fn approve(&self, _: &Prompt) -> Result<bool, String> {
        Ok(false)
    }
    fn passkey(&self, p: &PasskeyPrompt) -> Result<PasskeyAnswer, String> {
        self.asked.lock().unwrap().push(p.clone());
        self.answers
            .lock()
            .unwrap()
            .pop()
            .ok_or_else(|| "no window was expected".into())
    }
}

/// The browser's client makes a passkey and signs in with it, only through
/// the window, and only for the page's own website.
#[test]
fn a_website_makes_and_uses_a_passkey_through_the_window() {
    const VERIFIED: u8 = 0x04;
    let dir = tempfile::tempdir().unwrap();
    let long = Duration::from_secs(600);
    let (sock, d) = start_daemon(dir.path(), server::current_user(), long);
    let window = Arc::new(Window::default());
    d.lock().unwrap().set_approver(window.clone());
    let mut owner = C::new(&sock);
    init(&mut owner);
    let mut browser = C::new(&sock);
    let Response::Paired { token } = browser.ok(Request::Pair {
        client_name: "browser".into(),
        scope: ClientScope::Autofill,
        method: Some(pw()),
    }) else {
        panic!("expected Paired")
    };
    browser.token = Some(token);

    let allow = |account, typed: Option<&str>| PasskeyAnswer::Allow {
        account,
        typed: typed.map(s),
    };
    let next = |a| window.answers.lock().unwrap().push(a);
    let create = |exclude: Vec<Vec<u8>>, verification| Request::PasskeyCreate {
        origin: "https://login.example.com".into(),
        rp_id: Some("example.com".into()),
        challenge: vec![1; 32],
        user_handle: b"handle-1".to_vec(),
        user_name: "alex@example.com".into(),
        user_display_name: "Alex".into(),
        algorithms: vec![-257, -7],
        exclude,
        verification,
    };
    let get = |origin: &str, verification| Request::PasskeyGet {
        origin: origin.into(),
        rp_id: None,
        challenge: vec![2; 32],
        allow: vec![],
        verification,
    };
    let site = "https://example.com";
    use UserVerification::{Discouraged, Preferred, Required};

    // Off until a security key (or Touch ID or Windows Hello) is set up:
    // refused before any window, so the browser handles the request.
    assert!(!status(&mut owner).passkeys_ready);
    assert!(browser.err(get(site, Preferred)).contains("set up"));
    assert!(window.asked.lock().unwrap().is_empty());
    owner.ok(Request::AddFido2Slot {
        password: s(PW),
        pin: None,
        require_uv: false,
        label: "blue key".into(),
    });
    assert!(status(&mut owner).passkeys_ready);

    // Nothing saved yet: no window, so the browser can use its own.
    let none = browser.call(get(site, Preferred));
    assert!(matches!(
        none,
        Response::PasskeyRefused(PasskeyRefusal::NoPasskey)
    ));

    next(allow(0, None));
    let Response::PasskeyMade {
        credential_id,
        client_data_json,
        authenticator_data,
        ..
    } = browser.ok(create(vec![], Preferred))
    else {
        panic!("expected PasskeyMade")
    };
    assert_eq!(authenticator_data[32] & VERIFIED, 0);
    assert!(
        String::from_utf8(client_data_json)
            .unwrap()
            .contains(r#""origin":"https://login.example.com""#)
    );
    let asked = window.asked.lock().unwrap().pop().unwrap();
    assert_eq!(
        (asked.ask, asked.website.as_str(), asked.field),
        (PasskeyAsk::Create, "example.com", Field::Optional)
    );
    assert_eq!(asked.accounts, ["alex@example.com"]);
    let Response::Items(items) = owner.ok(Request::ListItems) else {
        panic!("expected Items")
    };
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].kind, vault_core::item::ItemKind::Passkey);
    assert_eq!(items[0].subtitle, "alex@example.com");
    assert!(items[0].key.is_none());
    // The key never reaches a client.
    let Response::Item { item, .. } = owner.ok(Request::GetItem { id: items[0].id }) else {
        panic!("expected Item")
    };
    assert!(item.key.is_none());

    // Locked: Secret Vault asks to unlock in its own window first, and that
    // counts as the check, so the sign-in window does not ask again.
    owner.ok(Request::Lock);
    assert!(!status(&mut owner).unlocked);
    next(allow(0, None)); // the sign-in window, asked second
    next(allow(0, Some(PW))); // the unlock window
    let Response::PasskeySigned {
        authenticator_data, ..
    } = browser.ok(get(site, Required))
    else {
        panic!("expected PasskeySigned")
    };
    assert_ne!(authenticator_data[32] & VERIFIED, 0);
    let asked = std::mem::take(&mut *window.asked.lock().unwrap());
    assert_eq!(
        (asked[0].ask, asked[0].field, asked[0].accounts.len()),
        (PasskeyAsk::Unlock, Field::Required, 0)
    );
    assert_eq!(
        (asked[1].ask, asked[1].field),
        (PasskeyAsk::SignIn, Field::Hidden)
    );

    // The typed master password verifies.
    next(allow(0, Some(PW)));
    let Response::PasskeySigned {
        credential_id: used,
        authenticator_data,
        user_handle,
        signature,
        ..
    } = browser.ok(get(site, Required))
    else {
        panic!("expected PasskeySigned")
    };
    assert_eq!(used, credential_id);
    assert_eq!(user_handle, b"handle-1");
    assert_ne!(authenticator_data[32] & VERIFIED, 0);
    assert!(!signature.is_empty());
    assert_eq!(
        window.asked.lock().unwrap().pop().unwrap().field,
        Field::Required
    );

    // A website that does not want the check is not told of one.
    next(allow(0, None));
    let Response::PasskeySigned {
        authenticator_data, ..
    } = browser.ok(get(site, Discouraged))
    else {
        panic!("expected PasskeySigned")
    };
    assert_eq!(authenticator_data[32] & VERIFIED, 0);
    assert_eq!(
        window.asked.lock().unwrap().pop().unwrap().field,
        Field::Hidden
    );

    // A required check that was not made, or failed, signs nothing.
    next(allow(0, None));
    assert!(browser.err(get(site, Required)).contains("requires"));
    next(allow(0, Some("wrong")));
    browser.err(get(site, Required));

    // Other websites get nothing, and no window appears for them.
    window.asked.lock().unwrap().clear();
    let other = browser.call(get("https://example.org", Preferred));
    assert!(matches!(
        other,
        Response::PasskeyRefused(PasskeyRefusal::NoPasskey)
    ));
    let mut stolen = get("https://example.org", Preferred);
    if let Request::PasskeyGet { rp_id, .. } = &mut stolen {
        *rp_id = Some("example.com".into());
    }
    assert!(browser.err(stolen).contains("may not use passkeys"));
    assert!(window.asked.lock().unwrap().is_empty());

    // The website already has this account's passkey.
    next(allow(0, None));
    let again = browser.call(create(vec![credential_id], Preferred));
    assert!(matches!(
        again,
        Response::PasskeyRefused(PasskeyRefusal::AlreadySaved)
    ));

    // Somewhere else, then no: nothing is saved.
    next(PasskeyAnswer::Elsewhere);
    let elsewhere = browser.call(create(vec![], Preferred));
    assert!(matches!(
        elsewhere,
        Response::PasskeyRefused(PasskeyRefusal::Elsewhere)
    ));
    next(PasskeyAnswer::Deny);
    let denied = browser.call(create(vec![], Preferred));
    assert!(matches!(
        denied,
        Response::PasskeyRefused(PasskeyRefusal::Declined)
    ));
    assert!(browser.err(create(vec![], Preferred)).contains("declined"));
    let Response::Items(items) = owner.ok(Request::ListItems) else {
        panic!("expected Items")
    };
    assert_eq!(items.len(), 1);

    // Declining to unlock refuses, and the vault stays locked.
    std::thread::sleep(Duration::from_secs(11));
    owner.ok(Request::Lock);
    next(PasskeyAnswer::Deny);
    assert!(matches!(
        browser.call(get(site, Preferred)),
        Response::PasskeyRefused(PasskeyRefusal::Declined)
    ));
    assert_eq!(
        window.asked.lock().unwrap().pop().unwrap().ask,
        PasskeyAsk::Unlock
    );
    assert!(!status(&mut owner).unlocked);
}

/// Serve the ssh-agent protocol for `d` on a second endpoint.
fn start_agent(dir: &Path, d: &server::Shared) -> std::path::PathBuf {
    #[cfg(unix)]
    let path = dir.join("run/agent.sock");
    #[cfg(windows)]
    let path = endpoint(dir);
    let l = server::bind(&path, false).unwrap();
    let d = d.clone();
    std::thread::spawn(move || {
        server::serve(l, server::current_user(), move |c, pid| {
            let _ = vaultd::ssh::connection(c, &d, pid);
        })
    });
    path
}

/// One raw agent request and its reply.
fn agent_call(path: &Path, body: &[u8]) -> Vec<u8> {
    use std::io::{Read, Write};
    let mut s = vault_ipc::local::connect(path).unwrap();
    s.write_all(&(body.len() as u32).to_be_bytes()).unwrap();
    s.write_all(body).unwrap();
    let mut len = [0u8; 4];
    s.read_exact(&mut len).unwrap();
    let mut out = vec![0u8; u32::from_be_bytes(len) as usize];
    s.read_exact(&mut out).unwrap();
    out
}

fn ssh_string(out: &mut Vec<u8>, b: &[u8]) {
    out.extend_from_slice(&(b.len() as u32).to_be_bytes());
    out.extend_from_slice(b);
}

/// Public key blobs and comments from an identities answer.
fn agent_list(path: &Path) -> Vec<(Vec<u8>, String)> {
    let r = agent_call(path, &[11]);
    assert_eq!(r[0], 12);
    let mut p = &r[5..];
    let mut take = || {
        let n = u32::from_be_bytes(p[..4].try_into().unwrap()) as usize;
        let v = p[4..4 + n].to_vec();
        p = &p[4 + n..];
        v
    };
    let n = u32::from_be_bytes(r[1..5].try_into().unwrap());
    (0..n)
        .map(|_| {
            let blob = take();
            (blob, String::from_utf8(take()).unwrap())
        })
        .collect()
}

fn agent_sign(path: &Path, blob: &[u8], data: &[u8]) -> Option<Vec<u8>> {
    let mut req = vec![13];
    ssh_string(&mut req, blob);
    ssh_string(&mut req, data);
    req.extend_from_slice(&0u32.to_be_bytes());
    let r = agent_call(path, &req);
    match r[0] {
        14 => Some(r[5..].to_vec()),
        5 => None,
        other => panic!("unexpected agent reply {other}"),
    }
}

/// Approves pairing never, and key use as the flag says.
struct UseApprover(
    std::sync::atomic::AtomicBool,
    Mutex<Vec<vaultd::approve::UsePrompt>>,
);

impl vaultd::approve::Approver for UseApprover {
    fn approve(&self, _: &Prompt) -> Result<bool, String> {
        Ok(false)
    }
    fn confirm_use(&self, p: &vaultd::approve::UsePrompt) -> Result<bool, String> {
        self.1.lock().unwrap().push(p.clone());
        Ok(self.0.load(std::sync::atomic::Ordering::SeqCst))
    }
}

#[test]
fn two_devices_sync_through_a_folder() {
    let shared = tempfile::tempdir().unwrap();
    let synced = shared.path().join("vault.svault");
    let (dir_a, dir_b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let long = Duration::from_secs(600);

    // Device A makes the vault and turns sync on.
    let mut a = C::new(&start(dir_a.path(), server::current_user(), long));
    let Response::Initialized { token, .. } = a.ok(Request::Init {
        password: s(PW),
        client_name: "cli".into(),
    }) else {
        unreachable!()
    };
    a.token = Some(token);
    let x = put(&mut a, None, "Wifi");
    let st = set_sync(&mut a, Some(&synced)).sync.unwrap();
    assert_eq!(st.error, None);
    assert!(synced.exists());

    // Device B has no vault: turning sync on joins A's, then pairing unlocks.
    let mut b = C::new(&start(dir_b.path(), server::current_user(), long));
    assert!(set_sync(&mut b, Some(&synced)).initialized);
    let Response::Paired { token } = b.ok(Request::Pair {
        client_name: "cli".into(),
        scope: ClientScope::Full,
        method: Some(pw()),
    }) else {
        unreachable!()
    };
    b.token = Some(token);
    assert_eq!(titles(&mut b), ["Wifi"]);

    // Edits flow both ways.
    put(&mut b, None, "From B");
    converge(&mut b, &mut a, |a| titles(a) == ["From B", "Wifi"]);

    // Edits made while B was offline conflict; both are kept.
    set_sync(&mut b, None);
    put(&mut a, Some(x), "Wifi home");
    put(&mut b, Some(x), "Wifi office");
    let st = set_sync(&mut b, Some(&synced)).sync.unwrap();
    assert_eq!(st.conflicts, 1);
    sync_now(&mut a);
    // The later edit wins; both landed in the same second here, so either
    // may, but both devices agree.
    let got = titles(&mut a);
    assert!(
        got == ["From B", "Wifi home (conflict)", "Wifi office"]
            || got == ["From B", "Wifi home", "Wifi office (conflict)"],
        "{got:?}"
    );
    assert_eq!(titles(&mut b), got);

    // A cloud service's conflict copy next to the synced file is merged too.
    set_sync(&mut b, None);
    put(&mut b, None, "Only in a copy");
    std::fs::copy(
        dir_b.path().join("data/vault.svault"),
        shared.path().join("vault (1).svault"),
    )
    .unwrap();
    let st = sync_now(&mut a);
    assert_eq!(st.other_copies, ["vault (1).svault"]);
    assert!(titles(&mut a).contains(&"Only in a copy".to_owned()));
    set_sync(&mut b, Some(&synced));

    // A revokes the recovery code. B notices the new key, and takes it at
    // its next unlock.
    let Response::Slots(slots) = a.ok(Request::ListSlots) else {
        unreachable!()
    };
    let pw_slot = slots.iter().find(|s| s.kind == "password").unwrap().id;
    a.ok(Request::Revoke {
        keep: vec![(pw_slot, pw())],
    });
    put(&mut b, None, "Before the new key");
    assert!(sync_now(&mut b).error.unwrap().contains("re-keyed"));
    b.ok(Request::Lock);
    b.ok(Request::Unlock { method: pw() });
    assert_eq!(status(&mut b).sync.unwrap().error, None);
    let Response::Slots(slots) = b.ok(Request::ListSlots) else {
        unreachable!()
    };
    assert_eq!(slots.len(), 1);
    sync_now(&mut a);
    assert!(titles(&mut a).contains(&"Before the new key".to_owned()));
    assert_eq!(titles(&mut a), titles(&mut b));
}

#[test]
fn ssh_keys_and_agent() {
    use vault_ipc::KeyKind;
    let dir = tempfile::tempdir().unwrap();
    let (sock, d) = start_daemon(dir.path(), server::current_user(), Duration::from_secs(600));
    let approver = Arc::new(UseApprover(
        std::sync::atomic::AtomicBool::new(false),
        Mutex::new(Vec::new()),
    ));
    d.lock().unwrap().set_approver(approver.clone());
    let agent = start_agent(dir.path(), &d);
    let mut c = C::new(&sock);
    let Response::Initialized { token, .. } = c.ok(Request::Init {
        password: s(PW),
        client_name: "cli".into(),
    }) else {
        panic!()
    };
    c.token = Some(token);
    assert!(agent_list(&agent).is_empty());

    let Response::ItemSaved { id } = c.ok(Request::GenerateKey {
        title: "laptop".into(),
        kind: KeyKind::SshEd25519,
        confirm: false,
    }) else {
        panic!()
    };
    let Response::PublicKey(line) = c.ok(Request::PublicKey { id }) else {
        panic!()
    };
    assert!(line.starts_with("ssh-ed25519 "));
    let Response::Items(items) = c.ok(Request::ListItems) else {
        panic!()
    };
    assert!(items[0].key.as_deref().unwrap().contains("SHA256:"));

    // Clients never see the private key, and editing keeps it.
    let Response::Item { item, .. } = c.ok(Request::GetItem { id }) else {
        panic!()
    };
    assert!(item.key.is_none());
    let mut edited = item.clone();
    edited.notes = "my laptop key".into();
    c.ok(Request::PutItem {
        id: Some(id),
        item: edited,
    });
    let Response::PublicKey(again) = c.ok(Request::PublicKey { id }) else {
        panic!()
    };
    assert_eq!(again, line);

    // The agent lists and signs with it.
    let ids = agent_list(&agent);
    assert_eq!(ids.len(), 1);
    assert_eq!(ids[0].1, "laptop");
    let blob = ids[0].0.clone();
    let sig = agent_sign(&agent, &blob, b"data to sign").unwrap();
    {
        use signature::Verifier;
        let pk = ssh_key::PublicKey::from_openssh(&line).unwrap();
        let sig = ssh_key::Signature::try_from(sig.as_slice()).unwrap();
        Verifier::verify(&pk, b"data to sign", &sig).unwrap();
    }
    assert!(agent_sign(&agent, b"unknown key", b"x").is_none());

    // With confirm on, the user is asked; declining fails the signature.
    c.ok(Request::SetKeyConfirm { id, confirm: true });
    let mut git = b"SSHSIG".to_vec();
    ssh_string(&mut git, b"git");
    assert!(agent_sign(&agent, &blob, &git).is_none());
    approver.0.store(true, std::sync::atomic::Ordering::SeqCst);
    assert!(agent_sign(&agent, &blob, &git).is_some());
    let asked = approver.1.lock().unwrap().clone();
    assert_eq!(asked.len(), 2);
    assert_eq!(asked[1].key, "laptop");
    assert_eq!(asked[1].purpose, "sign a git commit or tag");

    // Export needs the password again.
    assert!(
        c.err(Request::ExportKey {
            id,
            method: UnlockMethod::Password {
                password: s("wrong password")
            },
        })
        .contains("wrong")
    );
    let Response::ExportedKey(private) = c.ok(Request::ExportKey { id, method: pw() }) else {
        panic!()
    };
    assert!(private.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));

    // Import the exported key under another title: same public key.
    let Response::ItemSaved { id: id2 } = c.ok(Request::ImportSshKey {
        title: "copy".into(),
        private: private.clone(),
        passphrase: None,
        confirm: false,
    }) else {
        panic!()
    };
    let Response::PublicKey(copy) = c.ok(Request::PublicKey { id: id2 }) else {
        panic!()
    };
    assert_eq!(copy.split(' ').nth(1), line.split(' ').nth(1));
    assert!(
        c.err(Request::ImportSshKey {
            title: "bad".into(),
            private: s("not a key"),
            passphrase: None,
            confirm: false,
        })
        .contains("not an OpenSSH private key")
    );

    // Locked: nothing listed, nothing signed.
    c.ok(Request::Lock);
    assert!(agent_list(&agent).is_empty());
    assert!(agent_sign(&agent, &blob, b"x").is_none());
}

#[test]
fn pgp_keys_sign_encrypt_and_ask_first() {
    let dir = tempfile::tempdir().unwrap();
    let (sock, d) = start_daemon(dir.path(), server::current_user(), Duration::from_secs(600));
    let approver = Arc::new(UseApprover(
        std::sync::atomic::AtomicBool::new(false),
        Mutex::new(Vec::new()),
    ));
    d.lock().unwrap().set_approver(approver.clone());
    let mut c = C::new(&sock);
    let Response::Initialized { token, .. } = c.ok(Request::Init {
        password: s(PW),
        client_name: "cli".into(),
    }) else {
        panic!()
    };
    c.token = Some(token);
    let Response::ItemSaved { id: me } = c.ok(Request::GeneratePgpKey {
        title: "me".into(),
        user_id: "Me <me@example.com>".into(),
        post_quantum: false,
        confirm: false,
    }) else {
        panic!()
    };
    let Response::ItemSaved { id: pq } = c.ok(Request::GeneratePgpKey {
        title: "pq".into(),
        user_id: "PQ <pq@example.com>".into(),
        post_quantum: true,
        confirm: true,
    }) else {
        panic!()
    };
    let Response::PublicKey(cert) = c.ok(Request::PublicKey { id: me }) else {
        panic!()
    };
    assert!(cert.starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----"));

    // Encrypt to both, signed by `me` (no approval needed for `me`).
    let Response::Bytes(ct) = c.ok(Request::PgpEncrypt {
        to_items: vec![pq],
        to_certs: vec![cert.clone().into_bytes()],
        data: Zeroizing::new(b"meet at noon".to_vec()),
        armor: true,
        sign_with: Some(me),
    }) else {
        panic!()
    };
    // Keys that need no approval are tried first: `me` decrypts silently.
    let Response::Decrypted { plaintext, key } = c.ok(Request::PgpDecrypt {
        message: ct.clone(),
    }) else {
        panic!()
    };
    assert_eq!(&*plaintext, b"meet at noon");
    assert_eq!(key, "me");
    assert!(approver.1.lock().unwrap().is_empty());

    // Signing with `pq` needs approval: declined, then allowed.
    assert!(
        c.err(Request::PgpSign {
            id: pq,
            data: b"v1.0".to_vec(),
            armor: true,
            text: false,
        })
        .contains("declined")
    );
    approver.0.store(true, std::sync::atomic::Ordering::SeqCst);
    let Response::Bytes(sig) = c.ok(Request::PgpSign {
        id: pq,
        data: b"v1.0".to_vec(),
        armor: true,
        text: false,
    }) else {
        panic!()
    };
    let asked = approver.1.lock().unwrap().clone();
    assert_eq!(asked.last().unwrap().key, "pq");
    assert_eq!(asked.last().unwrap().purpose, "sign data with OpenPGP");
    let Response::Verified(who) = c.ok(Request::PgpVerify {
        data: b"v1.0".to_vec(),
        signature: sig.clone(),
        certs: vec![],
    }) else {
        panic!()
    };
    assert!(who.ends_with("PQ <pq@example.com>"));
    assert!(
        c.err(Request::PgpVerify {
            data: b"v1.1".to_vec(),
            signature: sig,
            certs: vec![],
        })
        .contains("does not verify")
    );

    // Export, then import under another title.
    let Response::ExportedKey(armored) = c.ok(Request::ExportKey {
        id: me,
        method: pw(),
    }) else {
        panic!()
    };
    assert!(armored.starts_with("-----BEGIN PGP PRIVATE KEY BLOCK-----"));
    let Response::ItemSaved { .. } = c.ok(Request::ImportPgpKey {
        title: "me again".into(),
        key: Zeroizing::new(armored.as_bytes().to_vec()),
        passphrase: None,
        confirm: false,
    }) else {
        panic!()
    };
    let Response::Items(items) = c.ok(Request::ListItems) else {
        panic!()
    };
    assert_eq!(items.iter().filter(|i| i.key.is_some()).count(), 3);
}

#[test]
fn quick_unlock_with_windows_hello() {
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    let dir = tempfile::tempdir().unwrap();
    let allow = Arc::new(AtomicBool::new(true));
    let asked = Arc::new(AtomicU32::new(0));
    let mut hw = soft_hw();
    hw.presence = Some(Arc::new(SoftPresence {
        allow: allow.clone(),
        asked: asked.clone(),
    }));
    let (sock, _d) = start_daemon_with(
        dir.path(),
        server::current_user(),
        Duration::from_secs(600),
        hw,
    );
    let mut c = C::new(&sock);
    let Response::Initialized { token, .. } = c.ok(Request::Init {
        password: s(PW),
        client_name: "cli".into(),
    }) else {
        panic!()
    };
    c.token = Some(token);
    let Response::ItemSaved { id } = c.ok(Request::PutItem {
        id: None,
        item: login("Example", "https://example.com"),
    }) else {
        panic!()
    };
    let hello = || Request::Unlock {
        method: UnlockMethod::Hello,
    };

    // Off by default: locking forgets the key.
    let st = status(&mut c);
    assert!(st.quick_unlock.supported);
    assert_eq!(st.quick_unlock.hours, 0);
    c.ok(Request::Lock);
    assert!(c.err(hello()).contains("not available"));
    assert_eq!(asked.load(Ordering::SeqCst), 0);
    c.ok(Request::Unlock { method: pw() });

    // Turning it on needs Windows Hello, and at most a day.
    assert!(
        c.err(Request::SetQuickUnlock { hours: 25 })
            .contains("at most")
    );
    allow.store(false, Ordering::SeqCst);
    assert!(
        c.err(Request::SetQuickUnlock { hours: 8 })
            .contains("cancelled")
    );
    allow.store(true, Ordering::SeqCst);
    c.ok(Request::SetQuickUnlock { hours: 8 });
    assert_eq!(status(&mut c).quick_unlock.hours, 8);

    // Lock, then Windows Hello opens it again.
    c.ok(Request::Lock);
    let st = status(&mut c);
    assert!(!st.unlocked);
    assert!(st.quick_unlock.until.is_some());
    c.ok(hello());
    assert!(status(&mut c).unlocked);
    assert!(matches!(
        c.ok(Request::GetItem { id }),
        Response::Item { .. }
    ));

    // Hello never stands in for a full method.
    assert!(
        C::new(&sock)
            .err(Request::Pair {
                client_name: "x".into(),
                scope: ClientScope::Full,
                method: Some(UnlockMethod::Hello),
            })
            .contains("password")
    );

    // Three failed checks forget the key.
    c.ok(Request::Lock);
    allow.store(false, Ordering::SeqCst);
    c.err(hello());
    c.err(hello());
    assert!(c.err(hello()).contains("quick unlock is off"));
    allow.store(true, Ordering::SeqCst);
    assert!(c.err(hello()).contains("not available"));
    assert!(status(&mut c).quick_unlock.until.is_none());

    // A full lock forgets it too, and a password unlock brings it back.
    c.ok(Request::Unlock { method: pw() });
    c.ok(Request::LockFully);
    assert!(c.err(hello()).contains("not available"));
    c.ok(Request::Unlock { method: pw() });
    c.ok(Request::Lock);
    c.ok(hello());

    // Off again: locking forgets the key.
    c.ok(Request::SetQuickUnlock { hours: 0 });
    c.ok(Request::Lock);
    assert!(c.err(hello()).contains("not available"));
}

#[test]
fn phone_passkey_slots() {
    use vault_hw::Fido2;
    // The "phone": the PRF output a passkey gives is hmac-secret with the
    // WebAuthn PRF salt, which the soft key computes the same way.
    let phone = SoftFido2 {
        device_secret: [7; 32],
        pin: "1111".into(),
        counter: Mutex::new(0),
    };
    let dir = tempfile::tempdir().unwrap();
    let sock = start(dir.path(), server::current_user(), Duration::from_secs(600));
    let mut c = C::new(&sock);
    let Response::Initialized { token, .. } = c.ok(Request::Init {
        password: s(PW),
        client_name: "t".into(),
    }) else {
        panic!()
    };
    c.token = Some(token);

    // Nothing to offer a phone yet; a touch-only key slot is not offered.
    c.ok(Request::AddFido2Slot {
        password: s(PW),
        pin: None,
        require_uv: false,
        label: "touch-only key".into(),
    });
    let Response::PasskeySlots(none) = c.ok(Request::PasskeySlots) else {
        panic!()
    };
    assert!(none.is_empty());

    // Enroll: the client made the passkey and asked it for the PRF output.
    let cred = phone
        .enroll(vaultd::daemon::RP_ID, Some("1111"), true)
        .unwrap();
    let prf_input = [3u8; 32];
    let out = |input: &[u8; 32]| {
        let hw = phone
            .hmac_secret(vaultd::daemon::RP_ID, &cred, input, Some("1111"), true)
            .unwrap();
        Zeroizing::new(hw.expose().to_vec())
    };
    assert!(
        c.err(Request::AddPasskeySlot {
            password: s(PW),
            credential_id: cred.clone(),
            prf_input,
            prf_output: Zeroizing::new(vec![1; 31]),
            label: "phone".into(),
        })
        .contains("32 bytes")
    );
    let Response::SlotAdded { id, .. } = c.ok(Request::AddPasskeySlot {
        password: s(PW),
        credential_id: cred.clone(),
        prf_input,
        prf_output: out(&prf_input),
        label: "phone".into(),
    }) else {
        panic!()
    };
    let Response::Slots(slots) = c.ok(Request::ListSlots) else {
        panic!()
    };
    let phone_slot = slots.iter().find(|s| s.id == id).unwrap();
    assert_eq!(
        (phone_slot.kind.as_str(), phone_slot.label.as_str()),
        ("fido2", "phone")
    );

    // Locked: the client learns what to ask the phone, without a token.
    c.ok(Request::Lock);
    let mut anon = C::new(&sock);
    let Response::PasskeySlots(offered) = anon.ok(Request::PasskeySlots) else {
        panic!()
    };
    assert_eq!(offered.len(), 1);
    assert_eq!(offered[0].credential_id, cred);
    assert_eq!(offered[0].rp_id, vaultd::daemon::RP_ID);
    assert_eq!(offered[0].prf_input, prf_input);

    let passkey = |password: &str, credential_id: &[u8], prf_output| UnlockMethod::Passkey {
        password: s(password),
        credential_id: credential_id.to_vec(),
        prf_output,
    };
    // Wrong PRF output, wrong password, unknown credential: all refused.
    assert!(
        c.err(Request::Unlock {
            method: passkey(PW, &cred, out(&[4; 32]))
        })
        .contains("wrong")
    );
    assert!(
        c.err(Request::Unlock {
            method: passkey("wrong password", &cred, out(&prf_input))
        })
        .contains("wrong")
    );
    assert!(
        c.err(Request::Unlock {
            method: passkey(PW, b"other", out(&prf_input))
        })
        .contains("no slot")
    );
    c.ok(Request::Unlock {
        method: passkey(PW, &cred, out(&prf_input)),
    });
    c.ok(Request::ListItems);

    // A new client can pair with the phone too.
    let Response::Paired { .. } = anon.ok(Request::Pair {
        client_name: "second".into(),
        scope: ClientScope::Full,
        method: Some(passkey(PW, &cred, out(&prf_input))),
    }) else {
        panic!()
    };
}

/// A presence check that waits while `hold` is set, like a Windows Hello
/// prompt nobody has answered yet.
struct HeldPresence {
    hold: Arc<std::sync::atomic::AtomicBool>,
}

impl vaultd::hw::Presence for HeldPresence {
    fn check_available(&self) -> vaultd::hw::HwResult<()> {
        Ok(())
    }

    fn verify(&self, _message: &str) -> vaultd::hw::HwResult<()> {
        while self.hold.load(std::sync::atomic::Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(10));
        }
        Ok(())
    }
}

#[test]
fn open_hello_prompt_does_not_block_other_clients() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let dir = tempfile::tempdir().unwrap();
    let hold = Arc::new(AtomicBool::new(false));
    let mut hw = soft_hw();
    hw.presence = Some(Arc::new(HeldPresence { hold: hold.clone() }));
    let (sock, _d) = start_daemon_with(
        dir.path(),
        server::current_user(),
        Duration::from_secs(600),
        hw,
    );
    let mut c = C::new(&sock);
    let Response::Initialized { token, .. } = c.ok(Request::Init {
        password: s(PW),
        client_name: "cli".into(),
    }) else {
        panic!()
    };
    c.token = Some(token.clone());
    c.ok(Request::SetQuickUnlock { hours: 8 });
    c.ok(Request::Lock);

    // The prompt is up and unanswered.
    hold.store(true, Ordering::SeqCst);
    let waiting = {
        let sock = sock.clone();
        let token = token.clone();
        std::thread::spawn(move || {
            let mut c = C::new(&sock);
            c.token = Some(token);
            c.ok(Request::Unlock {
                method: UnlockMethod::Hello,
            })
        })
    };
    std::thread::sleep(Duration::from_millis(200));

    // Another client is still answered, and can unlock another way.
    let mut other = C::new(&sock);
    other.token = Some(token);
    assert!(!status(&mut other).unlocked);
    other.ok(Request::Unlock { method: pw() });
    assert!(status(&mut other).unlocked);

    // Answering the prompt late is harmless.
    hold.store(false, Ordering::SeqCst);
    assert!(matches!(waiting.join().unwrap(), Response::Ok));
    assert!(status(&mut other).unlocked);
}

#[test]
fn backups_and_snapshots() {
    let dir = tempfile::tempdir().unwrap();
    let sock = start(dir.path(), server::current_user(), Duration::from_secs(600));
    let mut c = C::new(&sock);
    let Response::Initialized { token, .. } = c.ok(Request::Init {
        password: s(PW),
        client_name: "cli".into(),
    }) else {
        panic!()
    };
    c.token = Some(token);

    // Nothing was replaced yet, so there is nothing to snapshot.
    let Response::Snapshots(none) = c.ok(Request::Snapshots) else {
        panic!()
    };
    assert!(none.is_empty());

    // The encrypted file can be saved, and parses as a vault file.
    let Response::Bytes(file) = c.ok(Request::ExportVault { snapshot: None }) else {
        panic!()
    };
    assert!(vault_core::ParsedVault::parse(&file).is_ok());

    // Revoke keeps the file as it was before, whatever the rate limit says.
    let Response::Slots(slots) = c.ok(Request::ListSlots) else {
        panic!()
    };
    let pw_slot = slots.iter().find(|s| s.kind == "password").unwrap().id;
    c.ok(Request::Revoke {
        keep: vec![(pw_slot, UnlockMethod::Password { password: s(PW) })],
    });
    let Response::Snapshots(list) = c.ok(Request::Snapshots) else {
        panic!()
    };
    assert_eq!(list.len(), 1);
    assert!(list[0].name.ends_with("-revoke.svault"));
    let Response::Bytes(old) = c.ok(Request::ExportVault {
        snapshot: Some(list[0].name.clone()),
    }) else {
        panic!()
    };
    assert_eq!(old, file, "the snapshot is the file before the revoke");

    // Only names the daemon listed can be read.
    assert!(
        c.err(Request::ExportVault {
            snapshot: Some("../vault".into())
        })
        .contains("no such snapshot")
    );
}

#[test]
fn trash_restore_purge_and_password_history() {
    let dir = tempfile::tempdir().unwrap();
    let sock = start(dir.path(), server::current_user(), Duration::from_secs(600));
    let mut c = C::new(&sock);
    let Response::Initialized { token, .. } = c.ok(Request::Init {
        password: s(PW),
        client_name: "cli".into(),
    }) else {
        panic!()
    };
    c.token = Some(token);
    let id = put(&mut c, None, "Mail");

    // Deleting moves to the trash: gone from the list and from fill, there to restore.
    c.ok(Request::DeleteItem { id });
    let Response::Items(list) = c.ok(Request::ListItems) else {
        panic!()
    };
    assert!(list.is_empty());
    assert!(c.err(Request::GetItem { id }).contains("in the trash"));
    let Response::Trash(t) = c.ok(Request::ListTrash) else {
        panic!()
    };
    assert_eq!(t.len(), 1);
    assert_eq!(t[0].title, "Mail");
    assert_eq!(t[0].purge_at - t[0].trashed_at, 30 * 86_400);
    c.ok(Request::RestoreItem { id });
    let Response::Items(list) = c.ok(Request::ListItems) else {
        panic!()
    };
    assert_eq!(list.len(), 1);
    assert!(
        c.err(Request::RestoreItem { id })
            .contains("not in the trash")
    );

    // Only what is in the trash can be purged.
    assert!(
        c.err(Request::PurgeItem { id })
            .contains("only an item in the trash")
    );
    c.ok(Request::DeleteItem { id });
    c.ok(Request::PurgeItem { id });
    let Response::Trash(t) = c.ok(Request::ListTrash) else {
        panic!()
    };
    assert!(t.is_empty());

    // A changed password goes to the history; the history is not in GetItem.
    let mut bank = login("Bank", "https://bank.example.com");
    bank.password = "the first one".into();
    let Response::ItemSaved { id } = c.ok(Request::PutItem {
        id: None,
        item: bank,
    }) else {
        panic!()
    };
    let Response::Item { mut item, .. } = c.ok(Request::GetItem { id }) else {
        panic!()
    };
    let first = item.password.clone();
    assert_eq!(first, "the first one");
    item.password = "a different one".into();
    c.ok(Request::PutItem { id: Some(id), item });
    let Response::Item { item, .. } = c.ok(Request::GetItem { id }) else {
        panic!()
    };
    assert!(item.fields.iter().all(|f| !f.name.starts_with("Vault ")));
    let Response::History(h) = c.ok(Request::PasswordHistory { id }) else {
        panic!()
    };
    assert_eq!(h.len(), 1);
    assert_eq!(h[0].1.as_str(), first);

    // Health: reused and weak passwords come back as ids and titles only,
    // never the passwords themselves; trashed logins are not checked.
    for t in ["Reuse A", "Reuse B"] {
        let mut l = login(t, "https://reuse.example.com");
        l.password = "same old secret 0xB0".into();
        c.ok(Request::PutItem { id: None, item: l });
    }
    let mut weak = login("Weak", "https://weak.example.com");
    weak.password = "password1".into();
    weak.totp = None;
    let Response::ItemSaved { id: weak_id } = c.ok(Request::PutItem {
        id: None,
        item: weak,
    }) else {
        panic!()
    };
    let Response::Health(r) = c.ok(Request::Health) else {
        panic!()
    };
    let titles =
        |v: &[vault_ipc::HealthItem]| v.iter().map(|i| i.title.clone()).collect::<Vec<_>>();
    assert!(r.reused.iter().any(|g| titles(g) == ["Reuse A", "Reuse B"]));
    assert!(r.weak.iter().any(|i| i.id == weak_id && i.title == "Weak"));
    let shown = format!("{r:?}");
    // The weak login has a website and no one-time code; the others have one.
    assert!(r.no_code.iter().any(|i| i.id == weak_id));
    assert!(r.no_code.iter().all(|i| i.title != "Reuse A"));
    for secret in ["same old secret 0xB0", "password1"] {
        assert!(!shown.contains(secret), "health report leaked a secret");
    }
    let before = r.checked;
    c.ok(Request::DeleteItem { id: weak_id });
    let Response::Health(r) = c.ok(Request::Health) else {
        panic!()
    };
    assert_eq!(r.checked, before - 1);
    assert!(r.weak.iter().all(|i| i.id != weak_id));

    // Empty the trash.
    c.ok(Request::DeleteItem { id });
    c.ok(Request::EmptyTrash);
    let Response::Trash(t) = c.ok(Request::ListTrash) else {
        panic!()
    };
    assert!(t.is_empty());

    // A locked vault gives an error, not an empty report.
    c.ok(Request::Lock);
    assert!(c.err(Request::Health).contains("locked"));
}

#[test]
fn activity_log_records_what_happened_without_secrets() {
    let dir = tempfile::tempdir().unwrap();
    let sock = start(dir.path(), server::current_user(), Duration::from_secs(600));
    let mut c = C::new(&sock);
    let Response::Initialized { token, .. } = c.ok(Request::Init {
        password: s(PW),
        client_name: "cli".into(),
    }) else {
        panic!()
    };
    c.token = Some(token);
    c.ok(Request::Lock);
    // A wrong password is logged as a failure.
    let bad = c.call(Request::Unlock {
        method: UnlockMethod::Password {
            password: s("not the password"),
        },
    });
    assert!(matches!(bad, Response::Error(_)));
    c.ok(Request::Unlock {
        method: UnlockMethod::Password { password: s(PW) },
    });
    let Response::Activity(list) = c.ok(Request::Activity { limit: 10 }) else {
        panic!()
    };
    // Newest first.
    let seen: Vec<(&str, bool)> = list.iter().map(|a| (a.event.as_str(), a.ok)).collect();
    assert_eq!(
        seen,
        [
            ("unlock", true),
            // The first unlock after init makes this device's keys.
            ("device-keys-made", true),
            ("unlock", false),
            ("lock", true),
            ("init", true)
        ]
    );
    assert!(
        list.iter()
            .all(|a| a.who == "cli" || a.who == "unpaired" || a.who == "vaultd")
    );
    let log = std::fs::read_to_string(dir.path().join("activity.log"))
        .or_else(|_| {
            std::fs::read_dir(dir.path())
                .unwrap()
                .flatten()
                .find_map(|e| std::fs::read_to_string(e.path().join("activity.log")).ok())
                .ok_or(())
        })
        .unwrap_or_default();
    assert!(!log.contains(PW));
}

/// A presence check like polkit's on Linux: it needs the requesting
/// program's PID, records it, and can be held open.
struct PeerPresence {
    hold: Arc<std::sync::atomic::AtomicBool>,
    peers: Arc<Mutex<Vec<Option<u32>>>>,
}

impl vaultd::hw::Presence for PeerPresence {
    fn check_available(&self) -> vaultd::hw::HwResult<()> {
        Err("needs the requesting program".into())
    }

    fn verify(&self, _message: &str) -> vaultd::hw::HwResult<()> {
        Err("needs the requesting program".into())
    }

    fn check_available_for(&self, peer: Option<u32>) -> vaultd::hw::HwResult<()> {
        peer.map(|_| ()).ok_or("no peer".into())
    }

    fn verify_for(&self, _message: &str, peer: Option<u32>) -> vaultd::hw::HwResult<()> {
        self.peers.lock().unwrap().push(peer);
        while self.hold.load(std::sync::atomic::Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(10));
        }
        peer.map(|_| ()).ok_or("no peer".into())
    }
}

#[test]
fn quick_unlock_asks_for_the_requesting_program() {
    use std::sync::atomic::{AtomicBool, Ordering};
    let dir = tempfile::tempdir().unwrap();
    let hold = Arc::new(AtomicBool::new(false));
    let peers = Arc::new(Mutex::new(Vec::new()));
    let mut hw = soft_hw();
    hw.presence = Some(Arc::new(PeerPresence {
        hold: hold.clone(),
        peers: peers.clone(),
    }));
    let (sock, _d) = start_daemon_with(
        dir.path(),
        server::current_user(),
        Duration::from_secs(600),
        hw,
    );
    let mut c = C::new(&sock);
    let Response::Initialized { token, .. } = c.ok(Request::Init {
        password: s(PW),
        client_name: "cli".into(),
    }) else {
        panic!()
    };
    c.token = Some(token.clone());

    // Turning it on and quick unlocking both ask about this process.
    c.ok(Request::SetQuickUnlock { hours: 8 });
    c.ok(Request::Lock);
    c.ok(Request::Unlock {
        method: UnlockMethod::Hello,
    });
    let me = Some(std::process::id());
    assert_eq!(*peers.lock().unwrap(), vec![me, me]);

    // An open "turn on" prompt does not stall other clients, and a vault
    // that locked meanwhile is not changed by a late answer.
    c.ok(Request::SetQuickUnlock { hours: 0 });
    hold.store(true, Ordering::SeqCst);
    let waiting = {
        let sock = sock.clone();
        let token = token.clone();
        std::thread::spawn(move || {
            let mut c = C::new(&sock);
            c.token = Some(token);
            c.call(Request::SetQuickUnlock { hours: 4 })
        })
    };
    std::thread::sleep(Duration::from_millis(200));
    let mut other = C::new(&sock);
    other.token = Some(token);
    other.ok(Request::LockFully);
    hold.store(false, Ordering::SeqCst);
    assert!(matches!(waiting.join().unwrap(), Response::Error(_)));
    other.ok(Request::Unlock { method: pw() });
    assert_eq!(status(&mut other).quick_unlock.hours, 0);
}

fn init(c: &mut C) {
    let Response::Initialized { token, .. } = c.ok(Request::Init {
        password: s(PW),
        client_name: "cli".into(),
    }) else {
        unreachable!()
    };
    c.token = Some(token);
}

fn collections(c: &mut C) -> Vec<vault_ipc::CollectionInfo> {
    match c.ok(Request::Collections) {
        Response::Collections(v) => v,
        _ => unreachable!(),
    }
}

fn mailbox_access(device: &str) -> vault_ipc::CloudDevice {
    vault_ipc::CloudDevice {
        server: "https://vault-sync.example.com".into(),
        mailbox: "0123456789abcdef0123456789abcdef".into(),
        device: device.into(),
        token: s(&"t".repeat(43)),
        ca_cert: None,
    }
}

#[test]
fn a_family_shares_a_collection() {
    let (dir_a, dir_b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let long = Duration::from_secs(600);
    let mut a = C::new(&start(dir_a.path(), server::current_user(), long));
    let mut b = C::new(&start(dir_b.path(), server::current_user(), long));
    init(&mut a);
    init(&mut b);

    // Each person makes a sharing card; Sam sends theirs to Alex.
    let Response::SharingCard { .. } = a.ok(Request::SharingIdentity {
        name: Some("Alex".into()),
    }) else {
        unreachable!()
    };
    let Response::SharingCard { card, safety, .. } = b.ok(Request::SharingIdentity {
        name: Some("Sam".into()),
    }) else {
        unreachable!()
    };

    // Alex makes the collection, adds Sam and moves an item in.
    let Response::Collections(cs) = a.ok(Request::CollectionCreate {
        name: "Family".into(),
        device: mailbox_access("00000000000000aa"),
    }) else {
        unreachable!()
    };
    let cid = cs[0].id;
    assert!(cs[0].owner);
    let Response::Collections(cs) = a.ok(Request::CollectionAddMember {
        id: cid,
        name: String::new(),
        card: card.clone(),
    }) else {
        unreachable!()
    };
    assert_eq!(cs[0].members[1].name, "Sam");
    assert_eq!(cs[0].members[1].safety, safety);
    let wifi = put(&mut a, None, "Home wifi");
    put(&mut a, None, "Alex only");
    a.ok(Request::MoveItem {
        id: wifi,
        to: Some(cid),
    });

    // The "server": copy the cloud copy from one person to the other.
    let hex = data_encoding::HEXLOWER.encode(&cid);
    let copy = |d: &tempfile::TempDir| {
        d.path()
            .join("data/shared")
            .join(&hex)
            .join("cloud/vault.svault")
    };
    let file = std::fs::read(copy(&dir_a)).unwrap();
    let Response::Collections(cs) = b.ok(Request::CollectionJoin {
        device: mailbox_access("00000000000000bb"),
        file,
    }) else {
        unreachable!()
    };
    assert!(!cs[0].owner);
    assert_eq!(cs[0].members[0].name, "Alex");
    let Response::Items(items) = b.ok(Request::ListItems) else {
        unreachable!()
    };
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].title, "Home wifi");
    assert_eq!(items[0].collection, Some((cid, "Family".to_owned())));

    // Sam edits it; Alex gets the change.
    put(&mut b, Some(wifi), "Home wifi 5G");
    std::fs::copy(copy(&dir_b), copy(&dir_a)).unwrap();
    a.ok(Request::SyncNow);
    assert_eq!(titles(&mut a), ["Alex only", "Home wifi 5G"]);

    // Sam cannot change who is in it.
    assert!(
        b.err(Request::CollectionRemoveMember {
            id: cid,
            member: cs[0].members[0].fingerprint,
        })
        .contains("only the person who made")
    );

    // Alex removes Sam: the key is rotated and Sam's copy no longer opens
    // what Alex writes from now on.
    let sam = collections(&mut a)[0].members[1].fingerprint;
    a.ok(Request::CollectionRemoveMember {
        id: cid,
        member: sam,
    });
    put(&mut a, Some(wifi), "New wifi password");
    std::fs::copy(copy(&dir_a), copy(&dir_b)).unwrap();
    b.ok(Request::SyncNow);
    let c = &collections(&mut b)[0];
    assert!(
        c.error.as_deref().unwrap().contains("no longer a member"),
        "{:?}",
        c.error
    );
    // The message stays while nothing new arrives, past the daemon's own
    // checks of the folder every few seconds.
    std::thread::sleep(Duration::from_secs(7));
    let c = &collections(&mut b)[0];
    assert!(
        c.error
            .as_deref()
            .is_some_and(|e| e.contains("no longer a member")),
        "{:?}",
        c.error
    );
    assert!(!titles(&mut b).contains(&"New wifi password".to_owned()));

    // Moving an item back out of the collection.
    a.ok(Request::MoveItem { id: wifi, to: None });
    assert_eq!(collections(&mut a)[0].items, 0);
    assert_eq!(titles(&mut a), ["Alex only", "New wifi password"]);
}

/// Says yes or no to every approval window, and keeps what it was asked.
#[derive(Default)]
struct Answers {
    yes: Mutex<Vec<bool>>,
    asked: Mutex<Vec<Prompt>>,
}

impl Approver for Answers {
    fn approve(&self, p: &Prompt) -> Result<bool, String> {
        self.asked.lock().unwrap().push(p.clone());
        self.yes
            .lock()
            .unwrap()
            .pop()
            .ok_or_else(|| "no window was expected".into())
    }
}

/// The browser searches the whole vault (titles and usernames only), fills a
/// login from another site only after the window, and saves new logins; a
/// changed password waits for the window too.
#[test]
fn the_browser_searches_fills_elsewhere_and_saves_logins() {
    let dir = tempfile::tempdir().unwrap();
    let (sock, d) = start_daemon(dir.path(), server::current_user(), Duration::from_secs(600));
    let window = Arc::new(Answers::default());
    d.lock().unwrap().set_approver(window.clone());
    let mut owner = C::new(&sock);
    init(&mut owner);
    let mut browser = C::new(&sock);
    let Response::Paired { token } = browser.ok(Request::Pair {
        client_name: "browser".into(),
        scope: ClientScope::Autofill,
        method: Some(pw()),
    }) else {
        panic!("expected Paired")
    };
    browser.token = Some(token);
    let Response::ItemSaved { id: shop } = owner.ok(Request::PutItem {
        id: None,
        item: login("Shop", "https://shop.example"),
    }) else {
        panic!("expected ItemSaved")
    };

    // Search: summaries only, any case, by title, username or address.
    for q in ["SHOP", "test-user", "shop.example"] {
        let Response::Items(found) = browser.ok(Request::SearchForFill { query: q.into() }) else {
            panic!("expected Items")
        };
        assert_eq!(found.len(), 1, "{q}");
        assert_eq!(found[0].title, "Shop");
    }
    let Response::Items(none) = browser.ok(Request::SearchForFill {
        query: "bank".into(),
    }) else {
        panic!("expected Items")
    };
    assert!(none.is_empty());
    assert!(
        browser
            .err(Request::SearchForFill { query: " ".into() })
            .contains("type")
    );

    // Another site: only through the window, and only the username and password.
    window.yes.lock().unwrap().push(true);
    let Response::Item { item, .. } = browser.ok(Request::GetForFillElsewhere {
        id: shop,
        origin: "https://shop-partner.example".into(),
    }) else {
        panic!("expected Item")
    };
    assert_eq!(item.username, "test-user");
    assert_eq!(item.password.len(), 18);
    assert!(item.totp.is_none() && item.urls.is_empty());
    match window.asked.lock().unwrap().pop().unwrap() {
        Prompt::Login(p) => {
            assert!(!p.update);
            assert_eq!(p.origin, "https://shop-partner.example");
            assert!(p.item.contains("Shop") && p.item.contains("test-user"));
        }
        other => panic!("unexpected window {other:?}"),
    }
    assert!(
        browser
            .err(Request::GetForFillElsewhere {
                id: shop,
                origin: "http://shop-partner.example".into(),
            })
            .contains("https")
    );

    // Saving: a new login is added at once for the page's own address.
    let new_secret = "n".repeat(20);
    let save = |username: &str, secret: &str| Request::SaveLogin {
        origin: "https://new.example".into(),
        title: "New site".into(),
        username: username.into(),
        password: s(secret),
    };
    assert!(matches!(
        browser.ok(save("alex@example.com", &new_secret)),
        Response::ItemSaved { .. }
    ));
    // The same again: nothing to do, and no window.
    assert!(matches!(
        browser.ok(save("alex@example.com", &new_secret)),
        Response::Ok
    ));
    let Response::Items(found) = browser.ok(Request::FindForOrigin {
        origin: "https://new.example".into(),
    }) else {
        panic!("expected Items")
    };
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].title, "New site");
    let new_id = found[0].id;

    // A changed password waits for the window.
    let changed = "c".repeat(20);
    window.yes.lock().unwrap().push(true);
    assert!(matches!(
        browser.ok(save("alex@example.com", &changed)),
        Response::ItemSaved { .. }
    ));
    match window.asked.lock().unwrap().pop().unwrap() {
        Prompt::Login(p) => assert!(p.update && p.item.contains("New site")),
        other => panic!("unexpected window {other:?}"),
    }
    let Response::Item { item, .. } = owner.ok(Request::GetItem { id: new_id }) else {
        panic!("expected Item")
    };
    assert_eq!(item.password, changed);

    // Plain http pages are refused.
    assert!(
        browser
            .err(Request::SaveLogin {
                origin: "http://new.example".into(),
                title: String::new(),
                username: "alex@example.com".into(),
                password: s(&changed),
            })
            .contains("https")
    );

    // Said no: the password stays.
    window.yes.lock().unwrap().push(false);
    assert!(
        browser
            .err(save("alex@example.com", &"d".repeat(20)))
            .contains("not changed")
    );
    let Response::Item { item, .. } = owner.ok(Request::GetItem { id: new_id }) else {
        panic!("expected Item")
    };
    assert_eq!(item.password, changed);
}

/// Phishing defence through the browser's token: a lookalike page is named
/// with the real site and gets no login, even through the window; a
/// password typed on another site is recognized, and those checks are
/// rate-limited.
#[test]
fn the_browser_is_warned_about_lookalikes_and_reused_passwords() {
    let dir = tempfile::tempdir().unwrap();
    let (sock, d) = start_daemon(dir.path(), server::current_user(), Duration::from_secs(600));
    let window = Arc::new(Answers::default());
    d.lock().unwrap().set_approver(window.clone());
    let mut owner = C::new(&sock);
    init(&mut owner);
    let mut browser = C::new(&sock);
    let Response::Paired { token } = browser.ok(Request::Pair {
        client_name: "browser".into(),
        scope: ClientScope::Autofill,
        method: Some(pw()),
    }) else {
        panic!("expected Paired")
    };
    browser.token = Some(token);
    let Response::ItemSaved { id: paypal } = owner.ok(Request::PutItem {
        id: None,
        item: login("PayPal", "https://www.paypal.com"),
    }) else {
        panic!("expected ItemSaved")
    };
    let check = |c: &mut C, origin: &str| match c.ok(Request::CheckPage {
        origin: origin.into(),
    }) {
        Response::PageCheck(w) => w,
        _ => panic!("expected PageCheck"),
    };
    assert_eq!(check(&mut browser, "https://www.paypal.com"), None);
    assert_eq!(check(&mut browser, "https://history.paypal.com"), None);
    assert_eq!(check(&mut browser, "https://example.net"), None);
    assert_eq!(
        check(&mut browser, "https://paypa1.com"),
        Some(PageWarning::Lookalike {
            saved: "paypal.com".into(),
            why: Lookalike::Confusable,
            also_saved: false,
        })
    );
    assert_eq!(
        check(&mut browser, "https://192.0.2.7"),
        Some(PageWarning::IpAddress)
    );

    // Not even the window is offered on a lookalike.
    let refused = browser.err(Request::GetForFillElsewhere {
        id: paypal,
        origin: "https://paypa1.com".into(),
    });
    assert!(refused.contains("paypal.com"), "{refused}");
    assert!(window.asked.lock().unwrap().is_empty());
    assert!(
        browser
            .err(Request::GetForFill {
                id: paypal,
                origin: "https://paypa1.com".into(),
            })
            .contains("not bound")
    );

    // Reuse: only another site's password is reported, and only its site.
    let reuse = |c: &mut C, origin: &str, typed: &str| match c.ok(Request::CheckReuse {
        origin: origin.into(),
        password: s(typed),
    }) {
        Response::Reused(site) => site,
        _ => panic!("expected Reused"),
    };
    let saved = "x".repeat(18);
    assert_eq!(
        reuse(&mut browser, "https://paypa1.com", &saved).as_deref(),
        Some("paypal.com")
    );
    assert_eq!(reuse(&mut browser, "https://www.paypal.com", &saved), None);
    assert_eq!(
        reuse(&mut browser, "https://paypa1.com", &"y".repeat(18)),
        None
    );

    // Saving a login on the lookalike needs the window, which names both
    // sites; said no, nothing is saved.
    let save_here = || Request::SaveLogin {
        origin: "https://paypa1.com".into(),
        title: "PayPal".into(),
        username: "test-user".into(),
        password: s(&saved),
    };
    // Said yes: saved, and both sites now warn about each other.
    window.yes.lock().unwrap().push(true);
    let Response::ItemSaved { id: fake } = browser.ok(save_here()) else {
        panic!("expected ItemSaved")
    };
    match window.asked.lock().unwrap().pop().unwrap() {
        Prompt::Login(p) => {
            assert_eq!(p.like.as_deref(), Some("paypal.com"));
            assert_eq!(p.origin, "https://paypa1.com");
            assert!(!p.update);
        }
        other => panic!("unexpected window {other:?}"),
    }
    let pair = |saved: &str| {
        Some(PageWarning::Lookalike {
            saved: saved.into(),
            why: Lookalike::Confusable,
            also_saved: true,
        })
    };
    assert_eq!(
        check(&mut browser, "https://paypa1.com"),
        pair("paypal.com")
    );
    assert_eq!(
        check(&mut browser, "https://www.paypal.com"),
        pair("paypa1.com")
    );
    // Each site's own login still fills; the other's never does.
    assert!(matches!(
        browser.ok(Request::GetForFill {
            id: fake,
            origin: "https://paypa1.com".into(),
        }),
        Response::Item { .. }
    ));
    assert!(matches!(
        browser.ok(Request::GetForFill {
            id: paypal,
            origin: "https://www.paypal.com".into(),
        }),
        Response::Item { .. }
    ));
    assert!(
        browser
            .err(Request::GetForFillElsewhere {
                id: paypal,
                origin: "https://paypa1.com".into(),
            })
            .contains("paypal.com")
    );
    // The password is saved on paypa1.com too, which does not hide the warning.
    assert_eq!(
        reuse(&mut browser, "https://paypa1.com", &saved).as_deref(),
        Some("paypal.com")
    );

    // Limits are per site: one site using up its checks leaves the others.
    for _ in 0..6 {
        reuse(&mut browser, "https://sub.example.net", "guess");
    }
    let limited = browser.err(Request::CheckReuse {
        origin: "https://other.example.net".into(),
        password: s(&saved),
    });
    assert!(limited.contains("too many"), "{limited}");
    assert_eq!(
        reuse(&mut browser, "https://paypa1.com", &saved).as_deref(),
        Some("paypal.com")
    );
    // ...and an overall cap keeps many sites from being a guessing tool.
    let mut refused = 0;
    for i in 0..20 {
        if let Response::Error(_) = browser.call(Request::CheckReuse {
            origin: format!("https://site{i}.example"),
            password: s("guess"),
        }) {
            refused += 1;
        }
    }
    assert!(refused > 0, "the overall cap");

    // Page checks: answered from the cache, and limited per site otherwise.
    for i in 0..30 {
        check(&mut browser, &format!("https://s{i}.evil.example"));
    }
    let limited = browser.err(Request::CheckPage {
        origin: "https://s30.evil.example".into(),
    });
    assert!(limited.contains("too many"), "{limited}");
    check(&mut browser, "https://s0.evil.example");
    check(&mut browser, "https://example.org");

    // Said no: nothing is saved.
    window.yes.lock().unwrap().push(false);
    assert!(
        browser
            .err(Request::SaveLogin {
                origin: "https://paypa1.com".into(),
                title: "PayPal".into(),
                username: "someone-else".into(),
                password: s(&saved),
            })
            .contains("not saved")
    );
    let Response::Items(here) = browser.ok(Request::FindForOrigin {
        origin: "https://paypa1.com".into(),
    }) else {
        panic!("expected Items")
    };
    assert_eq!(here.len(), 1);
}

/// The vault file in `path`, opened with the password slot.
fn open_file(path: &Path) -> vault_core::Vault {
    let bytes = std::fs::read(path).unwrap();
    let parsed = vault_core::ParsedVault::parse(&bytes).unwrap();
    let slot = parsed
        .slots()
        .find(|s| matches!(s.factor, vault_core::Factor::PasswordOnly))
        .unwrap()
        .id;
    parsed
        .unlock(
            &slot,
            &vault_core::Unlock::Password {
                password: PW,
                hw_key: None,
            },
        )
        .unwrap()
}

/// docs/design/README.md B5: a system record (item schema 4) written by a
/// newer version survives everything this version does to the vault, and
/// never shows up as an item. It runs this version's code only; versions
/// 0.2.0-beta.3 to beta.5 handle records that do not decode the same way
/// (skip in listings, copy as bytes), which a test with those binaries
/// should still confirm before the activity log ships.
#[test]
fn system_records_are_kept_and_never_listed() {
    let shared = tempfile::tempdir().unwrap();
    let synced = shared.path().join("vault.svault");
    let dir = tempfile::tempdir().unwrap();
    let mut c = C::new(&start(
        dir.path(),
        server::current_user(),
        Duration::from_secs(600),
    ));
    let Response::Initialized { token, .. } = c.ok(Request::Init {
        password: s(PW),
        client_name: "cli".into(),
    }) else {
        unreachable!()
    };
    c.token = Some(token);
    let kept = put(&mut c, None, "Ordinary");
    set_sync(&mut c, Some(&synced));

    // A newer version on another device adds a system record.
    let record: Vec<u8> = [
        &[vault_core::item::SYSTEM_RECORD_SCHEMA][..],
        b"log segment",
    ]
    .concat();
    let mut v = open_file(&synced);
    let rid = v.new_item_id(&mut vault_core::OsRandom).unwrap();
    v.put_item(&mut vault_core::OsRandom, &rid, &record)
        .unwrap();
    std::fs::write(&synced, v.to_bytes(&mut vault_core::OsRandom).unwrap()).unwrap();
    assert_eq!(sync_now(&mut c).error, None);

    // Never listed, searched, filled, checked or offered.
    assert_eq!(titles(&mut c), ["Ordinary"]);
    let Response::Items(found) = c.ok(Request::FindForOrigin {
        origin: "https://example.com".into(),
    }) else {
        panic!()
    };
    assert!(found.iter().all(|i| i.id != rid));
    let Response::Trash(t) = c.ok(Request::ListTrash) else {
        panic!()
    };
    assert!(t.is_empty());
    // A client cannot read, overwrite, trash or purge it.
    c.err(Request::GetItem { id: rid });
    c.err(Request::PutItem {
        id: Some(rid),
        item: login("Takeover", "https://example.com"),
    });
    c.err(Request::DeleteItem { id: rid });
    c.err(Request::PurgeItem { id: rid });
    c.err(Request::RestoreItem { id: rid });
    // Nor move it into a collection that exists.
    c.ok(Request::SharingIdentity {
        name: Some("Alex".into()),
    });
    let Response::Collections(cs) = c.ok(Request::CollectionCreate {
        name: "Family".into(),
        device: mailbox_access("00000000000000aa"),
    }) else {
        unreachable!()
    };
    c.err(Request::MoveItem {
        id: rid,
        to: Some(cs[0].id),
    });
    assert_eq!(titles(&mut c), ["Ordinary"]);
    c.ok(Request::EmptyTrash);

    // Writes, edits, deletes and a revoke (new vault key) keep it.
    put(&mut c, Some(kept), "Ordinary, edited");
    let gone = put(&mut c, None, "Short-lived");
    c.ok(Request::DeleteItem { id: gone });
    c.ok(Request::PurgeItem { id: gone });
    let Response::Slots(slots) = c.ok(Request::ListSlots) else {
        unreachable!()
    };
    let pw_slot = slots.iter().find(|s| s.kind == "password").unwrap().id;
    c.ok(Request::Revoke {
        keep: vec![(pw_slot, pw())],
    });
    assert_eq!(sync_now(&mut c).error, None);
    assert_eq!(titles(&mut c), ["Ordinary, edited"]);

    // The record is still there, byte for byte, in the local and the synced
    // copy, under the new vault key.
    for path in [dir.path().join("data/vault.svault"), synced] {
        let v = open_file(&path);
        assert_eq!(
            v.get_item(&rid).unwrap().as_slice(),
            &record[..],
            "{path:?}"
        );
    }
}

/// device-management.md 4.1: the first unlock makes the device and standby
/// keys, sealed with the (software) TPM; later unlocks open the same key; a
/// revoke re-seals it under the new vault key; a key file that was swapped
/// or broken is replaced, never trusted.
// macOS keeps the device key without a chip seal for now, so there is
// no TPM kind to check there.
#[test]
#[cfg_attr(target_os = "macos", ignore = "no chip-sealed device key on macOS")]
fn device_keys_are_made_once_and_follow_the_vault_key() {
    use vault_core::device::{HwKind, device_seed_info, standby_seed_info};
    let dir = tempfile::tempdir().unwrap();
    let sock = start(dir.path(), server::current_user(), Duration::from_secs(600));
    let mut c = C::new(&sock);
    let Response::Initialized { token, .. } = c.ok(Request::Init {
        password: s(PW),
        client_name: "cli".into(),
    }) else {
        unreachable!()
    };
    c.token = Some(token);
    let state = dir.path().join("state");
    let read = |n: &str| std::fs::read(state.join(n)).unwrap();
    // Init leaves the vault open; enrolment happens at the first unlock.
    c.ok(Request::Lock);
    c.ok(Request::Unlock { method: pw() });
    let first = read("device-key");
    let info = device_seed_info(&first).unwrap();
    assert_eq!(info.hw_kind, HwKind::Tpm);
    assert!(!info.hw_blob.is_empty());
    assert_eq!(read("device-hw"), [HwKind::Tpm as u8]);
    let standby = read("standby-key");
    assert_eq!(standby_seed_info(&standby).unwrap().hw_kind, HwKind::Tpm);
    #[cfg(unix)]
    for n in ["device-key", "standby-key"] {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(state.join(n))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o077, 0, "{n} is readable by others");
    }

    // A later unlock opens the same key: nothing is rewritten.
    c.ok(Request::Lock);
    c.ok(Request::Unlock { method: pw() });
    assert_eq!(read("device-key"), first);
    assert_eq!(read("standby-key"), standby);

    // A revoke rotates the vault key: the file is sealed again, and still
    // opens afterwards (not renewed at the next unlock).
    let Response::Slots(slots) = c.ok(Request::ListSlots) else {
        unreachable!()
    };
    let pw_slot = slots.iter().find(|s| s.kind == "password").unwrap().id;
    c.ok(Request::Revoke {
        keep: vec![(pw_slot, pw())],
    });
    let resealed = read("device-key");
    assert_ne!(resealed, first);
    c.ok(Request::Lock);
    c.ok(Request::Unlock { method: pw() });
    assert_eq!(read("device-key"), resealed);
    assert_eq!(read("standby-key"), standby);

    // A missing or broken standby key is replaced on its own; the device
    // key stays.
    std::fs::remove_file(state.join("standby-key")).unwrap();
    c.ok(Request::Lock);
    c.ok(Request::Unlock { method: pw() });
    assert_eq!(read("device-key"), resealed);
    let new_standby = read("standby-key");
    assert_ne!(new_standby, standby);
    std::fs::write(state.join("standby-key"), b"broken").unwrap();
    c.ok(Request::Lock);
    c.ok(Request::Unlock { method: pw() });
    assert_eq!(read("device-key"), resealed);
    assert!(standby_seed_info(&read("standby-key")).is_ok());

    // A file downgraded to "no hardware" is not accepted: new keys are made.
    let mut fake = resealed.clone();
    fake.truncate(8 + 16 + 8);
    fake.extend_from_slice(&[0, 0, 0]);
    fake.extend_from_slice(&[0u8; 24 + 32 + 48]);
    std::fs::write(state.join("device-key"), &fake).unwrap();
    c.ok(Request::Lock);
    c.ok(Request::Unlock { method: pw() });
    let renewed = read("device-key");
    assert_ne!(renewed, fake);
    assert_eq!(device_seed_info(&renewed).unwrap().hw_kind, HwKind::Tpm);
}

fn devices(c: &mut C) -> Vec<vault_ipc::DeviceInfo> {
    let Response::Devices(d) = c.ok(Request::Devices) else {
        panic!()
    };
    d
}

/// device-management.md 3.3: every device publishes a signed record in the
/// synced registry; each device sees the others; only a device renames
/// itself; a tampered record is not listed.
#[test]
fn devices_publish_signed_registry_records() {
    let shared = tempfile::tempdir().unwrap();
    let synced = shared.path().join("vault.svault");
    let (dir_a, dir_b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let long = Duration::from_secs(600);
    let mut a = C::new(&start(dir_a.path(), server::current_user(), long));
    let Response::Initialized { token, .. } = a.ok(Request::Init {
        password: s(PW),
        client_name: "cli".into(),
    }) else {
        unreachable!()
    };
    a.token = Some(token);
    set_sync(&mut a, Some(&synced));
    a.ok(Request::Lock);
    a.ok(Request::Unlock { method: pw() });
    let mine = devices(&mut a);
    assert_eq!(mine.len(), 1);
    assert!(mine[0].this_device);
    assert_eq!(mine[0].key_epoch, 0);
    assert_eq!(mine[0].last_seen % 86_400, 0);
    assert_eq!(mine[0].safety_code.len(), 29);

    // Renames: refused when empty, too long or with control characters.
    for bad in ["", "   ", "a\nb", &"x".repeat(65)] {
        a.err(Request::DeviceRename { name: bad.into() });
    }
    a.ok(Request::DeviceRename {
        name: "Work laptop".into(),
    });
    assert_eq!(devices(&mut a)[0].name, "Work laptop");
    a.err(Request::DeviceRename {
        name: "evil\u{202e}potpal".into(),
    });
    // The name stays across a lock, and the same day's unlock does not
    // change the record (the file itself does change: the activity log is
    // written with it).
    let before = devices(&mut a);
    a.ok(Request::Lock);
    a.ok(Request::Unlock { method: pw() });
    assert_eq!(devices(&mut a)[0].name, "Work laptop");
    assert_eq!(devices(&mut a)[0].key_epoch, 0);
    assert_eq!(devices(&mut a), before);

    // A second device joins through the folder and publishes its own.
    let mut b = C::new(&start(dir_b.path(), server::current_user(), long));
    assert!(set_sync(&mut b, Some(&synced)).initialized);
    let Response::Paired { token } = b.ok(Request::Pair {
        client_name: "cli".into(),
        scope: ClientScope::Full,
        method: Some(pw()),
    }) else {
        unreachable!()
    };
    b.token = Some(token);
    b.ok(Request::Lock);
    b.ok(Request::Unlock { method: pw() });
    converge(&mut b, &mut a, |a| devices(a).len() == 2);
    let seen_by_a = devices(&mut a);
    assert_eq!(seen_by_a.iter().filter(|d| d.this_device).count(), 1);
    assert!(
        seen_by_a
            .iter()
            .any(|d| d.name == "Work laptop" && d.this_device)
    );
    let seen_by_b = devices(&mut b);
    assert_eq!(seen_by_b.len(), 2);
    assert!(
        seen_by_b
            .iter()
            .any(|d| d.name == "Work laptop" && !d.this_device)
    );

    // Someone with the vault key edits A's record by hand: it no longer
    // verifies and is not listed. A is locked first, so that it cannot write
    // over the edit.
    a.ok(Request::Lock);
    let mut v = open_file(&synced);
    let a_id = seen_by_a.iter().find(|d| d.this_device).unwrap().id;
    let name = vault_core::registry::setting_name(a_id);
    let mut value = v.setting(&name).unwrap().to_vec();
    let at = value.len() / 3;
    value[at] ^= 1;
    v.set_setting(&name, Some(&value)).unwrap();
    let edited = v.to_bytes(&mut vault_core::OsRandom).unwrap();
    // B's own background sync may still write over it: put it back if so.
    for _ in 0..10 {
        std::fs::write(&synced, &edited).unwrap();
        sync_now(&mut b);
        if devices(&mut b).len() == 1 {
            break;
        }
    }
    assert_eq!(devices(&mut b).len(), 1);
}

/// A password made for one test, so no test depends on a fixed secret.
fn activity(c: &mut C) -> Vec<vault_ipc::DeviceLog> {
    let Response::ActivityAll { devices, .. } = c.ok(Request::ActivityAll) else {
        panic!("expected ActivityAll")
    };
    devices
}

fn wrong_pw() -> UnlockMethod {
    UnlockMethod::Password {
        password: s("not the password at all"),
    }
}

/// activity-log.md 3.4 and 10 "Pending notes": failed unlocks while
/// locked are signed notes that join the chain at the next unlock with
/// their own times; a note not signed by this device's standby key is
/// refused (and the refusal logged); the notes file carries no item ids.
#[test]
fn failed_unlocks_while_locked_join_the_chain() {
    use vault_core::actlog::{PendingFile, PendingNote, event};
    let dir = tempfile::tempdir().unwrap();
    let sock = start(dir.path(), server::current_user(), Duration::from_secs(600));
    let mut c = C::new(&sock);
    let Response::Initialized { token, .. } = c.ok(Request::Init {
        password: s(PW),
        client_name: "cli".into(),
    }) else {
        unreachable!()
    };
    c.token = Some(token);
    // Device and standby keys start at the first unlock.
    c.ok(Request::Lock);
    c.ok(Request::Unlock { method: pw() });
    let id = put(&mut c, None, "Bank");
    c.ok(Request::Lock);
    let before = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    c.err(Request::Unlock { method: wrong_pw() });
    c.err(Request::Unlock { method: wrong_pw() });
    let pending = dir.path().join("state/log-pending");
    let raw = std::fs::read(&pending).unwrap();
    assert_eq!(PendingFile::parse(&raw).notes.len(), 2);
    assert!(!raw.windows(16).any(|w| w == id));
    c.ok(Request::Unlock { method: pw() });
    assert!(!pending.exists(), "folded in and removed");
    let d = activity(&mut c).into_iter().find(|d| d.own).unwrap();
    assert_eq!(d.status, "intact", "{}", d.status);
    let failed: Vec<_> = d
        .entries
        .iter()
        .filter(|e| e.event == "unlock failed")
        .collect();
    assert_eq!(failed.len(), 2);
    for e in &failed {
        assert!(!e.ok && e.item.is_none());
        assert!(e.time >= before);
        assert_eq!(e.detail, "password, recorded while locked");
    }
    let words: Vec<&str> = d.entries.iter().map(|e| e.event.as_str()).collect();
    assert_eq!(
        &words[words.len() - 3..],
        ["unlock failed", "unlock failed", "unlock"]
    );
    assert_eq!(d.entries.last().unwrap().detail, "password");

    // A failed attempt while unlocked goes straight into the chain.
    c.err(Request::Pair {
        client_name: "x".into(),
        scope: ClientScope::Full,
        method: Some(wrong_pw()),
    });
    let d = activity(&mut c).into_iter().find(|d| d.own).unwrap();
    let last = d.entries.last().unwrap();
    assert_eq!(
        (last.event.as_str(), last.detail.as_str()),
        ("unlock failed", "password")
    );

    // A note signed by another standby key is refused, and that is logged.
    c.ok(Request::Lock);
    let vault_id = open_file(&dir.path().join("data/vault.svault")).vault_id();
    let device = u64::from_le_bytes(
        std::fs::read(dir.path().join("state/device"))
            .unwrap()
            .try_into()
            .unwrap(),
    );
    let forger = vault_core::device::StandbyKey::generate(&mut vault_core::OsRandom).unwrap();
    let mut f = PendingFile::default();
    f.push(
        PendingNote {
            time: 5,
            event: event::UNLOCK_FAILED,
            ok: false,
            extra: vec![1],
        }
        .sign(&forger, &vault_id, device)
        .unwrap(),
    );
    std::fs::write(&pending, f.to_bytes()).unwrap();
    c.ok(Request::Unlock { method: pw() });
    let d = activity(&mut c).into_iter().find(|d| d.own).unwrap();
    assert!(!d.entries.iter().any(|e| e.time == 5));
    assert!(
        d.entries
            .iter()
            .any(|e| e.detail == "1 notes made while locked were refused (bad signature)"),
        "{:?}",
        d.entries
    );
}

fn own_log(c: &mut C) -> vault_ipc::DeviceLog {
    activity(c).into_iter().find(|d| d.own).unwrap()
}

/// One unlocked daemon with device keys (they start at the first unlock).
fn logging_daemon(dir: &Path, idle: Duration) -> C {
    let mut c = C::new(&start(dir, server::current_user(), idle));
    let Response::Initialized { token, .. } = c.ok(Request::Init {
        password: s(PW),
        client_name: "cli".into(),
    }) else {
        unreachable!()
    };
    c.token = Some(token);
    c.ok(Request::Lock);
    c.ok(Request::Unlock { method: pw() });
    c
}

/// A device whose key changed (its key files lost, so new keys are made)
/// carries on after its old segments: it never writes over them, and the
/// old ones show as signed by a key it does not hold, not as intact.
#[test]
fn a_new_device_key_never_overwrites_older_log_segments() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = logging_daemon(dir.path(), Duration::from_secs(600));
    let id = put(&mut c, None, "Bank");
    c.ok(Request::GetItem { id });
    let old = own_log(&mut c);
    assert!(!old.segments.is_empty());
    c.ok(Request::Lock);
    for f in ["device-key", "device-key-prev", "device-hw"] {
        let _ = std::fs::remove_file(dir.path().join("state").join(f));
    }
    c.ok(Request::Unlock { method: pw() });
    c.ok(Request::GetItem { id });
    let now = own_log(&mut c);
    for seg in &old.segments {
        let s = vault_core::actlog::LogSegment::from_record(seg).unwrap();
        assert!(
            now.segments.iter().any(|n| n == seg)
                || now.segments.iter().any(|n| {
                    vault_core::actlog::LogSegment::from_record(n)
                        .is_ok_and(|x| x.segment_no == s.segment_no && x.device_fp == s.device_fp)
                }),
            "segment {} of the old key was overwritten",
            s.segment_no
        );
    }
    assert!(now.status.starts_with("unverified"), "{}", now.status);
    let max_old = old.entries.last().unwrap().seq;
    assert!(
        now.entries.iter().all(|e| e.seq > max_old),
        "seqs are not reused"
    );
}

/// A rolled-back vault (an older file and its generation put back) does
/// not make the device reuse seqs or segment ids: it carries on from its
/// checkpoint, so the lost entries show as a gap.
#[test]
fn a_rolled_back_log_carries_on_from_the_checkpoint() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = logging_daemon(dir.path(), Duration::from_secs(600));
    let id = put(&mut c, None, "Bank");
    c.ok(Request::GetItem { id });
    c.ok(Request::Lock);
    let vault = dir.path().join("data/vault.svault");
    let gens = dir.path().join("state/generations");
    let (old_vault, old_gens) = (
        std::fs::read(&vault).unwrap(),
        std::fs::read(&gens).unwrap(),
    );
    c.ok(Request::Unlock { method: pw() });
    c.ok(Request::GetItem { id });
    c.ok(Request::GetItem { id });
    let before = own_log(&mut c);
    let was = before.entries.last().unwrap().seq + 1;
    c.ok(Request::Lock);
    std::fs::write(&vault, old_vault).unwrap();
    std::fs::write(&gens, old_gens).unwrap();
    c.ok(Request::Unlock { method: pw() });
    let d = own_log(&mut c);
    let rb = d
        .entries
        .iter()
        .find(|e| e.detail.starts_with("own log rolled back"))
        .expect("rollback logged");
    assert!(rb.seq >= was, "seq {} reused (was {was})", rb.seq);
    assert!(d.status.starts_with("gap"), "{}", d.status);
    let seqs: Vec<u64> = d.entries.iter().map(|e| e.seq).collect();
    assert!(seqs.windows(2).all(|w| w[0] < w[1]), "{seqs:?}");
}

/// "Lock fully" drops the log and the device key like a lock, so a failed
/// unlock afterwards is a signed pending note, not lost.
#[test]
fn failed_unlocks_after_a_full_lock_are_noted() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = logging_daemon(dir.path(), Duration::from_secs(600));
    c.ok(Request::LockFully);
    c.err(Request::Unlock { method: wrong_pw() });
    assert!(dir.path().join("state/log-pending").exists());
    c.ok(Request::Unlock { method: pw() });
    let d = own_log(&mut c);
    assert!(d.entries.iter().any(|e| e.event == "unlock failed"));
}

/// Idle locks say so, and an unlock by pairing is logged with the
/// program's name.
#[test]
fn idle_locks_and_pairing_unlocks_are_logged() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = logging_daemon(dir.path(), Duration::from_secs(3));
    std::thread::sleep(Duration::from_millis(4500));
    assert!(!status(&mut c).unlocked);
    let Response::Paired { .. } = c.ok(Request::Pair {
        client_name: "new phone".into(),
        scope: ClientScope::Full,
        method: Some(pw()),
    }) else {
        unreachable!()
    };
    let d = own_log(&mut c);
    assert!(
        d.entries
            .iter()
            .any(|e| e.event == "lock" && e.detail == "idle"),
        "{:?}",
        d.entries
    );
    let last = d.entries.last().unwrap();
    assert_eq!(
        (
            last.event.as_str(),
            last.client.as_str(),
            last.detail.as_str()
        ),
        ("unlock", "new phone", "password")
    );
}

/// Notes made while locked stay on disk when the standby key cannot be
/// opened at unlock (here: its TPM seal does not answer), and join the log
/// at a later unlock that can check them.
#[test]
#[cfg_attr(target_os = "macos", ignore = "no chip-sealed standby key on macOS")]
fn pending_notes_wait_for_the_standby_key() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = logging_daemon(dir.path(), Duration::from_secs(600));
    c.ok(Request::Lock);
    c.err(Request::Unlock { method: wrong_pw() });
    let pending = dir.path().join("state/log-pending");
    assert!(pending.exists());
    let sk = dir.path().join("state/standby-key");
    let good = std::fs::read(&sk).unwrap();
    let blob = vault_core::device::standby_seed_info(&good)
        .unwrap()
        .hw_blob;
    assert_eq!(blob.len(), 64, "sealed by the (soft) TPM");
    let at = good.windows(64).position(|w| w == blob).unwrap();
    let mut bad = good.clone();
    bad[at + 40] ^= 1;
    std::fs::write(&sk, &bad).unwrap();
    c.ok(Request::Unlock { method: pw() });
    assert!(pending.exists(), "kept: the notes could not be checked");
    assert!(
        !own_log(&mut c)
            .entries
            .iter()
            .any(|e| e.event == "unlock failed" || e.event == "log cleared")
    );
    c.ok(Request::Lock);
    std::fs::write(&sk, &good).unwrap();
    c.ok(Request::Unlock { method: pw() });
    assert!(!pending.exists());
    let d = own_log(&mut c);
    assert!(
        d.entries
            .iter()
            .any(|e| e.event == "unlock failed" && e.detail.contains("recorded while locked"))
    );
}

/// A mirror file that is not one (wrong magic) is set aside, not read and
/// not deleted, and that is logged.
#[test]
fn an_unreadable_mirror_is_set_aside_and_logged() {
    let dir = tempfile::tempdir().unwrap();
    let mut c = logging_daemon(dir.path(), Duration::from_secs(600));
    c.ok(Request::Lock);
    let mirror = dir.path().join("state/log-mirror");
    std::fs::write(&mirror, b"not a mirror at all").unwrap();
    c.ok(Request::Unlock { method: pw() });
    assert_eq!(
        std::fs::read(dir.path().join("state/log-mirror.bad")).unwrap(),
        b"not a mirror at all"
    );
    let d = own_log(&mut c);
    assert!(
        d.entries
            .iter()
            .any(|e| e.detail.contains("not readable (19 bytes")),
        "{:?}",
        d.entries
    );
}

fn copy_dir(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for e in std::fs::read_dir(from).unwrap() {
        let e = e.unwrap();
        let t = to.join(e.file_name());
        if e.file_type().unwrap().is_dir() {
            copy_dir(&e.path(), &t);
        } else {
            std::fs::copy(e.path(), t).unwrap();
        }
    }
}

/// activity-log.md 3.4 and 10 "Mirror": entries made since the last write
/// are kept in the encrypted mirror, so a daemon that dies before writing
/// them loses nothing; the mirror holds no item id in the clear.
#[test]
fn the_mirror_recovers_entries_after_a_crash() {
    let dir = tempfile::tempdir().unwrap();
    let sock = start(dir.path(), server::current_user(), Duration::from_secs(600));
    let mut c = C::new(&sock);
    let Response::Initialized { token, .. } = c.ok(Request::Init {
        password: s(PW),
        client_name: "cli".into(),
    }) else {
        unreachable!()
    };
    c.token = Some(token.clone());
    c.ok(Request::Lock);
    c.ok(Request::Unlock { method: pw() });
    let id = put(&mut c, None, "Bank");
    let mirror = dir.path().join("state/log-mirror");
    assert!(!mirror.exists(), "the write took the mirror's entries");
    c.ok(Request::GetItem { id });
    c.ok(Request::GetItem { id });
    let raw = std::fs::read(&mirror).unwrap();
    assert!(raw.starts_with(b"VLOGM\0\0\x01"));
    assert_eq!(vault_core::actlog::parse_mirror(&raw).records.len(), 2);
    assert!(!raw.windows(16).any(|w| w == id));

    // "Crash": a second daemon on a copy of the files as they are now.
    let copy = tempfile::tempdir().unwrap();
    copy_dir(&dir.path().join("data"), &copy.path().join("data"));
    copy_dir(&dir.path().join("state"), &copy.path().join("state"));
    let mut c2 = C::new(&start(
        copy.path(),
        server::current_user(),
        Duration::from_secs(600),
    ));
    c2.token = Some(token);
    c2.ok(Request::Unlock { method: pw() });
    let d = activity(&mut c2).into_iter().find(|d| d.own).unwrap();
    assert_eq!(d.status, "intact", "{}", d.status);
    let words: Vec<&str> = d.entries.iter().map(|e| e.event.as_str()).collect();
    assert_eq!(
        &words[words.len() - 3..],
        ["item opened", "item opened", "unlock"],
        "{words:?}"
    );
    assert_eq!(d.entries[words.len() - 2].title.as_deref(), Some("Bank"));
    assert!(!d.entries.iter().any(|e| e.event == "log cleared"));
}

/// activity-log.md 5 "Verify": another device's log is checked with the
/// key in its signed registry record and shown with its name; the detail
/// setting is synced and stops item events.
#[test]
fn other_devices_logs_verify_through_the_registry() {
    let shared = tempfile::tempdir().unwrap();
    let synced = shared.path().join("vault.svault");
    let (dir_a, dir_b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let long = Duration::from_secs(600);
    let mut a = C::new(&start(dir_a.path(), server::current_user(), long));
    let Response::Initialized { token, .. } = a.ok(Request::Init {
        password: s(PW),
        client_name: "cli".into(),
    }) else {
        unreachable!()
    };
    a.token = Some(token);
    a.ok(Request::Lock);
    a.ok(Request::Unlock { method: pw() });
    let x = put(&mut a, None, "Wifi");
    a.ok(Request::GetItem { id: x });
    assert_eq!(set_sync(&mut a, Some(&synced)).sync.unwrap().error, None);

    let mut b = C::new(&start(dir_b.path(), server::current_user(), long));
    assert!(set_sync(&mut b, Some(&synced)).initialized);
    let Response::Paired { token } = b.ok(Request::Pair {
        client_name: "cli".into(),
        scope: ClientScope::Full,
        method: Some(pw()),
    }) else {
        unreachable!()
    };
    b.token = Some(token);
    let a_id = activity(&mut a)
        .into_iter()
        .find(|d| d.own)
        .unwrap()
        .device_id;
    converge(&mut a, &mut b, |b| {
        activity(b).iter().any(|d| {
            d.device_id == a_id
                && d.status.starts_with("chain intact")
                && d.status.contains("trust on first use")
                && d.entries.iter().any(|e| e.event == "item opened")
        })
    });
    let seen = activity(&mut b)
        .into_iter()
        .find(|d| d.device_id == a_id)
        .unwrap();
    assert!(!seen.own && seen.name.is_some());
    let opened = seen
        .entries
        .iter()
        .find(|e| e.event == "item opened")
        .unwrap();
    assert_eq!(opened.title.as_deref(), Some("Wifi"));

    assert_eq!(own_log(&mut a).status, "intact");

    // Less detail needs the master password; then item reads are no
    // longer logged on A, and the change is, with old and new values.
    let less = |proof| Request::SetActivitySettings {
        full_detail: false,
        keep_days: 30,
        proof,
    };
    assert!(a.err(less(None)).contains("master password"));
    assert!(a.err(less(Some(wrong_pw()))).contains("wrong"));
    let Response::ActivitySettings {
        keep_days, pending, ..
    } = a.ok(less(Some(pw())))
    else {
        unreachable!()
    };
    assert_eq!((keep_days, pending), (30, None));
    assert!(
        a.err(Request::SetActivitySettings {
            full_detail: false,
            keep_days: 7,
            proof: Some(pw()),
        })
        .contains("30, 90 or 365")
    );
    let n = own_log(&mut a).entries.len();
    a.ok(Request::GetItem { id: x });
    let d = own_log(&mut a);
    assert_eq!(d.entries.len(), n);
    let last = d.entries.last().unwrap();
    assert_eq!(last.event, "settings");
    assert_eq!(last.detail, "full detail, 90 days -> unlocks only, 30 days");

    // B sees the reduction but does not apply it until its user confirms.
    converge(&mut a, &mut b, |b| {
        matches!(
            b.ok(Request::ActivitySettings),
            Response::ActivitySettings {
                full_detail: true,
                keep_days: 90,
                pending: Some((false, 30)),
            }
        )
    });
    b.ok(Request::GetItem { id: x });
    assert_eq!(own_log(&mut b).entries.last().unwrap().event, "item opened");
    b.ok(Request::Lock);
    b.ok(Request::Unlock { method: pw() });
    assert!(matches!(
        b.ok(Request::ActivitySettings),
        Response::ActivitySettings {
            full_detail: true,
            pending: Some(_),
            ..
        }
    ));
    assert!(b.err(less(None)).contains("master password"));
    let Response::ActivitySettings {
        full_detail,
        pending,
        ..
    } = b.ok(less(Some(pw())))
    else {
        unreachable!()
    };
    assert!(!full_detail && pending.is_none());
    assert_eq!(own_log(&mut b).entries.last().unwrap().event, "settings");
}

fn fresh_password() -> String {
    let mut b = [0u8; 12];
    vault_core::SecureRandom::fill(&mut vault_core::OsRandom, &mut b).unwrap();
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// One unlocked daemon on a fresh vault with its own password.
fn fresh_daemon(dir: &Path) -> (C, String) {
    let pass = fresh_password();
    let mut c = C::new(&start(
        dir,
        server::current_user(),
        Duration::from_secs(600),
    ));
    let Response::Initialized { token, .. } = c.ok(Request::Init {
        password: s(&pass),
        client_name: "cli".into(),
    }) else {
        unreachable!()
    };
    c.token = Some(token);
    (c, pass)
}

fn method(pass: &str) -> UnlockMethod {
    UnlockMethod::Password { password: s(pass) }
}

fn relock(c: &mut C, pass: &str) {
    c.ok(Request::Lock);
    c.ok(Request::Unlock {
        method: method(pass),
    });
}

/// A crash between any two writes of the device key's files must not
/// replace the key (device-management.md 4.1): the registry identity (the
/// device key's safety code) is the same afterwards.
// macOS keeps the device key without a chip seal for now, so there is
// no TPM kind to check there.
#[test]
#[cfg_attr(target_os = "macos", ignore = "no chip-sealed device key on macOS")]
fn device_key_survives_crashes_between_its_writes() {
    use vault_core::device::{HwKind, device_seed_info};
    let dir = tempfile::tempdir().unwrap();
    let (mut c, pass) = fresh_daemon(dir.path());
    let state = dir.path().join("state");
    let read = |n: &str| std::fs::read(state.join(n)).unwrap();
    let code = |c: &mut C| devices(c)[0].safety_code.clone();
    relock(&mut c, &pass);
    let k0 = read("device-key");
    let my_code = code(&mut c);
    let vault_path = dir.path().join("data/vault.svault");

    // Window 1: the key file was written (claiming a TPM seal) but the kind
    // was not: the key is kept and the kind catches up.
    std::fs::write(state.join("device-hw"), [HwKind::None as u8]).unwrap();
    relock(&mut c, &pass);
    assert_eq!(read("device-key"), k0);
    assert_eq!(read("device-hw"), [HwKind::Tpm as u8]);
    assert_eq!(code(&mut c), my_code);
    assert!(!state.join("device-key-old").exists());

    // Window 2: the device key was sealed under the new vault key and the
    // old file kept, but the vault file was not written yet.
    let v0 = std::fs::read(&vault_path).unwrap();
    let Response::Slots(slots) = c.ok(Request::ListSlots) else {
        unreachable!()
    };
    let pw_slot = slots.iter().find(|s| s.kind == "password").unwrap().id;
    c.ok(Request::Revoke {
        keep: vec![(pw_slot, method(&pass))],
    });
    let k1 = read("device-key");
    assert_ne!(k1, k0);
    // A finished save leaves no kept copy.
    assert!(!state.join("device-key-prev").exists());
    c.ok(Request::Lock);
    std::fs::write(&vault_path, &v0).unwrap();
    std::fs::write(state.join("device-key-prev"), &k0).unwrap();
    c.ok(Request::Unlock {
        method: method(&pass),
    });
    assert_eq!(read("device-key"), k0, "the kept copy is restored");
    assert_eq!(code(&mut c), my_code);

    // A file that nothing opens (sealed under a vault key that is gone, no
    // kept copy) is replaced, and the old file is kept aside, not lost.
    let bad = k1.clone();
    c.ok(Request::Lock);
    std::fs::write(state.join("device-key"), &bad).unwrap();
    std::fs::remove_file(state.join("device-key-prev")).unwrap();
    c.ok(Request::Unlock {
        method: method(&pass),
    });
    assert_ne!(read("device-key"), bad);
    assert_eq!(read("device-key-old"), bad);
    assert_ne!(code(&mut c), my_code);
    let k2 = read("device-key");

    // A key file of another vault is not overwritten: it is kept under that
    // vault's name, and this vault's own comes back when it is there.
    let other_dir = tempfile::tempdir().unwrap();
    let (mut o, other_pass) = fresh_daemon(other_dir.path());
    relock(&mut o, &other_pass);
    let ko = std::fs::read(other_dir.path().join("state/device-key")).unwrap();
    let other_id = device_seed_info(&ko).unwrap().vault_id.unwrap();
    let mine_id = device_seed_info(&k2).unwrap().vault_id.unwrap();
    let hex = |id: [u8; 16]| id.iter().map(|b| format!("{b:02x}")).collect::<String>();
    c.ok(Request::Lock);
    std::fs::write(state.join("device-key"), &ko).unwrap();
    c.ok(Request::Unlock {
        method: method(&pass),
    });
    assert_eq!(read(&format!("device-key-v{}", hex(other_id))), ko);
    c.ok(Request::Lock);
    std::fs::write(state.join(format!("device-key-v{}", hex(mine_id))), &k2).unwrap();
    std::fs::write(
        state.join(format!("device-hw-v{}", hex(mine_id))),
        [HwKind::Tpm as u8],
    )
    .unwrap();
    std::fs::write(state.join("device-key"), &ko).unwrap();
    c.ok(Request::Unlock {
        method: method(&pass),
    });
    assert_eq!(read("device-key"), k2, "this vault's own key is restored");
}

/// A device key at the top of the epoch range is refused, not wrapped, and a
/// junk setting cannot hide real devices.
#[test]
fn registry_limits_epochs_and_junk() {
    let shared = tempfile::tempdir().unwrap();
    let synced = shared.path().join("vault.svault");
    let dir = tempfile::tempdir().unwrap();
    let (mut a, pass) = fresh_daemon(dir.path());
    set_sync(&mut a, Some(&synced));
    relock(&mut a, &pass);
    let mine = devices(&mut a);
    assert_eq!(mine.len(), 1);
    assert_eq!(mine[0].warning, None);

    // An epoch at the limit: the next record is refused, no panic or wrap.
    let state = dir.path().join("state");
    std::fs::write(state.join("registry-epoch"), u64::MAX.to_le_bytes()).unwrap();
    a.err(Request::DeviceRename {
        name: "Renamed".into(),
    });
    std::fs::write(state.join("registry-epoch"), 0u64.to_le_bytes()).unwrap();

    // 300 junk settings that sort before every real device do not hide it.
    let parsed = vault_core::ParsedVault::parse(&std::fs::read(&synced).unwrap()).unwrap();
    let slot = parsed
        .slots()
        .find(|s| matches!(s.factor, vault_core::Factor::PasswordOnly))
        .unwrap()
        .id;
    let mut v = parsed
        .unlock(
            &slot,
            &vault_core::Unlock::Password {
                password: &pass,
                hw_key: None,
            },
        )
        .unwrap();
    for i in 0..300u32 {
        v.set_setting(&format!("device/{i:016x}"), Some(&[7u8; 40]))
            .unwrap();
    }
    std::fs::write(&synced, v.to_bytes(&mut vault_core::OsRandom).unwrap()).unwrap();
    sync_now(&mut a);
    let listed = devices(&mut a);
    assert_eq!(listed.len(), 1, "{listed:?}");
    assert!(listed[0].this_device);

    // A record older than one seen before is shown with a warning.
    let mut seen = Vec::new();
    seen.extend_from_slice(&listed[0].id.to_le_bytes());
    seen.extend_from_slice(&5u64.to_le_bytes());
    seen.extend_from_slice(&[0u8; 32]);
    std::fs::write(state.join("registry-seen"), seen).unwrap();
    let warned = devices(&mut a);
    assert!(warned[0].warning.is_some(), "{warned:?}");
}

/// activity-log.md 5: unlocks, item reads and locks become signed, chained
/// entries; they reach the vault with the write at lock; the viewer shows
/// them as intact with the item's title; an export verifies, and an edited
/// segment does not.
#[test]
fn activity_log_is_chained_signed_and_survives_a_lock() {
    use vault_core::actlog::LogSegment;
    let dir = tempfile::tempdir().unwrap();
    let sock = start(dir.path(), server::current_user(), Duration::from_secs(600));
    let mut c = C::new(&sock);
    let Response::Initialized { token, .. } = c.ok(Request::Init {
        password: s(PW),
        client_name: "cli".into(),
    }) else {
        unreachable!()
    };
    c.token = Some(token);
    // Device keys, and so the log, start at the first unlock.
    c.ok(Request::Lock);
    c.ok(Request::Unlock { method: pw() });
    let id = put(&mut c, None, "Bank");
    c.ok(Request::GetItem { id });
    c.ok(Request::Lock);
    c.ok(Request::Unlock { method: pw() });
    let Response::ActivityAll { vault_id, devices } = c.ok(Request::ActivityAll) else {
        panic!("expected ActivityAll")
    };
    assert_eq!(devices.len(), 1);
    let d = &devices[0];
    assert!(d.own);
    assert_eq!(d.status, "intact");
    let words: Vec<&str> = d.entries.iter().map(|e| e.event.as_str()).collect();
    assert_eq!(words, ["unlock", "item opened", "lock", "unlock"]);
    let seqs: Vec<u64> = d.entries.iter().map(|e| e.seq).collect();
    assert_eq!(seqs, [0, 1, 2, 3]);
    assert_eq!(d.entries[1].title.as_deref(), Some("Bank"));

    // The same chain verifies from the stored records alone.
    let key = vault_core::device::DevicePublic::from_bytes(d.key.as_ref().unwrap()).unwrap();
    let segs: Vec<LogSegment> = d
        .segments
        .iter()
        .map(|b| LogSegment::from_record(b).unwrap())
        .collect();
    let ok = vault_core::actlog::verify_device_log(
        &vault_id,
        d.device_id,
        segs,
        std::slice::from_ref(&key),
    );
    assert!(ok.bad.is_empty() && ok.gaps.is_empty());

    // A changed entry breaks the signature.
    let mut seg = LogSegment::from_record(&d.segments[0]).unwrap();
    seg.entries[0].ok = !seg.entries[0].ok;
    let bad = vault_core::actlog::verify_device_log(&vault_id, d.device_id, vec![seg], &[key]);
    assert_eq!(bad.bad.len(), 1);

    // The log survives a restart of the chain: the next entry carries on.
    c.ok(Request::Lock);
    c.ok(Request::Unlock { method: pw() });
    let Response::ActivityAll { devices, .. } = c.ok(Request::ActivityAll) else {
        panic!("expected ActivityAll")
    };
    assert_eq!(devices[0].status, "intact");
    assert_eq!(devices[0].entries.last().unwrap().seq, 5);
}

/// An approver that answers every re-auth check and records what it was
/// asked (docs/design/item-reauth.md).
struct ReauthAsk {
    /// Answer with this recovery code instead of the password.
    recovery: Option<String>,
    asked: Mutex<Vec<ReauthPrompt>>,
}

impl Approver for ReauthAsk {
    fn approve(&self, _: &Prompt) -> Result<bool, String> {
        Ok(true)
    }
    fn reauth(&self, p: &ReauthPrompt) -> Result<UnlockMethod, String> {
        self.asked.lock().unwrap().push(p.clone());
        Ok(match &self.recovery {
            Some(code) => UnlockMethod::Recovery { code: s(code) },
            None => UnlockMethod::Password { password: s(PW) },
        })
    }
}

/// A daemon with a scripted re-auth approver installed.
fn reauth_daemon(dir: &Path) -> (std::path::PathBuf, server::Shared, Arc<ReauthAsk>) {
    let (sock, d) = start_daemon(dir, server::current_user(), Duration::from_secs(600));
    let ask = Arc::new(ReauthAsk {
        recovery: None,
        asked: Mutex::new(Vec::new()),
    });
    d.lock().unwrap().set_approver(ask.clone());
    (sock, d, ask)
}

/// Every release path checks "Ask again" once, and the grant then covers the
/// window until it ends (item-reauth.md 2, 5.4).
#[test]
fn reauth_checks_every_release_path_and_grants_after() {
    let dir = tempfile::tempdir().unwrap();
    let (sock, d, ask) = reauth_daemon(dir.path());
    let mut c = C::new(&sock);
    init(&mut c);
    let plain = put(&mut c, None, "Plain");
    // Unmarked: released without a check.
    let Response::Item { .. } = c.ok(Request::GetItem { id: plain }) else {
        panic!()
    };
    assert!(ask.asked.lock().unwrap().is_empty());

    let id = match c.ok(Request::PutItem {
        id: None,
        item: login("Bank", "https://bank.example"),
    }) {
        Response::ItemSaved { id } => id,
        _ => unreachable!(),
    };
    c.ok(Request::SetItemReauth { id, on: true });

    // One check covers every release path for the item within the grant.
    let site = "https://bank.example".to_owned();
    let Response::Item { .. } = c.ok(Request::GetItem { id }) else {
        panic!()
    };
    assert_eq!(ask.asked.lock().unwrap().len(), 1);
    for req in [
        Request::GetForFill {
            id,
            origin: site.clone(),
        },
        Request::Totp { id },
        Request::TotpForFill {
            id,
            origin: site.clone(),
        },
        Request::PasswordHistory { id },
        Request::GetItem { id },
    ] {
        let _ = c.ok(req);
    }
    // Plus one each for the two fills, which ask even within a grant.
    assert_eq!(ask.asked.lock().unwrap().len(), 3);

    // A zero-length window: every release path asks, each by its own name.
    d.lock().unwrap().set_reauth_window(0);
    for req in [
        Request::GetForFill {
            id,
            origin: site.clone(),
        },
        Request::Totp { id },
        Request::TotpForFill {
            id,
            origin: site.clone(),
        },
        Request::PasswordHistory { id },
        Request::GetItem { id },
    ] {
        let _ = c.ok(req);
    }
    let asked = ask.asked.lock().unwrap();
    // The two fills asked within the grant; these five follow the first three.
    assert_eq!(asked.len(), 8);
    let whos: Vec<&str> = asked.iter().skip(3).map(|p| p.what.as_str()).collect();
    assert_eq!(
        whos,
        [
            "fill the site",
            "show a code",
            "show a code",
            "its password history",
            "show it"
        ]
    );
    assert!(asked.iter().all(|p| p.item == "Bank"));
    assert_eq!(
        asked[0].factors,
        vec![ReauthFactor::Password, ReauthFactor::Recovery]
    );
    drop(asked);

    // Locking drops the grants: the next release asks again.
    d.lock().unwrap().set_reauth_window(60);
    let Response::Item { .. } = c.ok(Request::GetItem { id }) else {
        panic!()
    };
    let n = ask.asked.lock().unwrap().len();
    c.ok(Request::Lock);
    c.ok(Request::Unlock { method: pw() });
    let Response::Item { .. } = c.ok(Request::GetItem { id }) else {
        panic!()
    };
    assert_eq!(ask.asked.lock().unwrap().len(), n + 1);
}

/// Turning "ask again" off is itself checked, even right after a read.
#[test]
fn reauth_cannot_be_switched_off_without_a_check() {
    let dir = tempfile::tempdir().unwrap();
    let (sock, d, ask) = reauth_daemon(dir.path());
    let mut c = C::new(&sock);
    init(&mut c);
    let id = put(&mut c, None, "Bank");
    c.ok(Request::SetItemReauth { id, on: true });
    c.ok(Request::GetItem { id });
    // The read left a grant; switching off must ask all the same.
    let before = ask.asked.lock().unwrap().len();
    c.ok(Request::SetItemReauth { id, on: false });
    assert_eq!(ask.asked.lock().unwrap().len(), before + 1);
    drop(d);
}

/// Without an approver an "ask again" item is refused, and a wrong answer
/// grants nothing.
#[test]
fn reauth_refuses_without_a_window_and_on_a_wrong_answer() {
    let dir = tempfile::tempdir().unwrap();
    let (sock, _d) = start_daemon(dir.path(), server::current_user(), Duration::from_secs(600));
    let mut c = C::new(&sock);
    init(&mut c);
    let id = put(&mut c, None, "Bank");
    c.ok(Request::SetItemReauth { id, on: true });
    let err = c.err(Request::GetItem { id });
    assert!(err.contains("asks to be checked again"), "{err}");
    // An unmarked item needs no window.
    let plain = put(&mut c, None, "Plain");
    let Response::Item { .. } = c.ok(Request::GetItem { id: plain }) else {
        panic!()
    };

    struct Wrong;
    impl Approver for Wrong {
        fn approve(&self, _: &Prompt) -> Result<bool, String> {
            Err("unexpected approval".into())
        }
        fn reauth(&self, _: &ReauthPrompt) -> Result<UnlockMethod, String> {
            Ok(UnlockMethod::Password {
                password: s("not it"),
            })
        }
    }
    let dir2 = tempfile::tempdir().unwrap();
    let (sock2, d2) = start_daemon(
        dir2.path(),
        server::current_user(),
        Duration::from_secs(600),
    );
    d2.lock().unwrap().set_approver(Arc::new(Wrong));
    let mut c2 = C::new(&sock2);
    init(&mut c2);
    let id2 = put(&mut c2, None, "Bank");
    c2.ok(Request::SetItemReauth { id: id2, on: true });
    // A wrong answer is refused, and grants nothing: it asks again.
    assert!(c2.err(Request::GetItem { id: id2 }).contains("password"));
    assert!(c2.err(Request::GetItem { id: id2 }).contains("password"));
}

/// Grants are per client, and a zero-length window asks every time.
#[test]
fn reauth_grants_are_per_client_and_a_zero_window_asks_every_time() {
    let dir = tempfile::tempdir().unwrap();
    let (sock, d, ask) = reauth_daemon(dir.path());
    let mut owner = C::new(&sock);
    init(&mut owner);
    let mut browser = C::new(&sock);
    let Response::Paired { token } = browser.ok(Request::Pair {
        client_name: "browser".into(),
        scope: ClientScope::Full,
        method: Some(pw()),
    }) else {
        panic!()
    };
    browser.token = Some(token);
    let id = put(&mut owner, None, "Bank");
    owner.ok(Request::SetItemReauth { id, on: true });

    let Response::Item { .. } = owner.ok(Request::GetItem { id }) else {
        panic!()
    };
    assert_eq!(ask.asked.lock().unwrap().len(), 1);
    // Another client is a different grant.
    let Response::Item { .. } = browser.ok(Request::GetItem { id }) else {
        panic!()
    };
    assert_eq!(ask.asked.lock().unwrap().len(), 2);
    // The owner's grant still holds.
    let Response::Item { .. } = owner.ok(Request::GetItem { id }) else {
        panic!()
    };
    assert_eq!(ask.asked.lock().unwrap().len(), 2);
    // A zero-length window grants nothing.
    d.lock().unwrap().set_reauth_window(0);
    let Response::Item { .. } = owner.ok(Request::GetItem { id }) else {
        panic!()
    };
    assert_eq!(ask.asked.lock().unwrap().len(), 3);
}

/// `ExportKey` proves a factor itself: that proof is the check and the
/// grant, and a failed proof grants nothing.
#[test]
fn reauth_export_key_proves_and_grants() {
    use vault_ipc::KeyKind;
    let dir = tempfile::tempdir().unwrap();
    let (sock, _d, ask) = reauth_daemon(dir.path());
    let mut c = C::new(&sock);
    init(&mut c);
    let Response::ItemSaved { id } = c.ok(Request::GenerateKey {
        title: "laptop".into(),
        kind: KeyKind::SshEd25519,
        confirm: false,
    }) else {
        panic!()
    };
    c.ok(Request::SetItemReauth { id, on: true });

    // A failed proof: no grant, so the next release asks.
    assert!(
        c.err(Request::ExportKey {
            id,
            method: UnlockMethod::Password {
                password: s("wrong"),
            },
        })
        .contains("password")
    );
    let Response::Item { .. } = c.ok(Request::GetItem { id }) else {
        panic!()
    };
    assert_eq!(ask.asked.lock().unwrap().len(), 1);

    // The proof of a successful export is the check: no window, and a grant.
    let Response::ExportedKey(_) = c.ok(Request::ExportKey { id, method: pw() }) else {
        panic!()
    };
    assert_eq!(ask.asked.lock().unwrap().len(), 1);
    let Response::Item { .. } = c.ok(Request::GetItem { id }) else {
        panic!()
    };
    assert_eq!(ask.asked.lock().unwrap().len(), 1);
}

/// Filling a card checks "Ask again" before the card's own window, and an
/// identity is checked when it fills a form.
#[test]
fn reauth_card_and_identity_fills_check() {
    use vault_core::item::{Card, Identity, ItemKind};
    let dir = tempfile::tempdir().unwrap();
    let (sock, _d, ask) = reauth_daemon(dir.path());
    let mut owner = C::new(&sock);
    init(&mut owner);
    let mut card = ItemData::new(ItemKind::Card, "Travel");
    card.card = Some(Card {
        holder: "A Person".into(),
        number: "4111111111111111".into(),
        exp_month: 7,
        exp_year: 2031,
        cvv: "123".into(),
        pin: "9999".into(),
    });
    let Response::ItemSaved { id: card_id } = owner.ok(Request::PutItem {
        id: None,
        item: card,
    }) else {
        panic!()
    };
    let mut home = ItemData::new(ItemKind::Identity, "Home");
    home.identity = Some(Identity {
        given_name: "Alex".into(),
        family_name: "Example".into(),
        ..Identity::default()
    });
    let Response::ItemSaved { id: home_id } = owner.ok(Request::PutItem {
        id: None,
        item: home,
    }) else {
        panic!()
    };
    owner.ok(Request::SetItemReauth {
        id: card_id,
        on: true,
    });
    owner.ok(Request::SetItemReauth {
        id: home_id,
        on: true,
    });
    let mut b = C::new(&sock);
    let Response::Paired { token } = b.ok(Request::Pair {
        client_name: "browser".into(),
        scope: ClientScope::Autofill,
        method: Some(pw()),
    }) else {
        panic!()
    };
    b.token = Some(token);
    let shop = "https://shop.example".to_owned();

    // The re-auth check comes before the card's own window.
    let Response::Item { .. } = b.ok(Request::CardForFill {
        id: card_id,
        origin: shop.clone(),
    }) else {
        panic!()
    };
    let Response::Item { .. } = b.ok(Request::IdentityForFill {
        id: home_id,
        origin: shop.clone(),
    }) else {
        panic!()
    };
    let asked = ask.asked.lock().unwrap();
    assert_eq!(asked.len(), 2);
    assert_eq!(asked[0].what, "fill the card");
    assert_eq!(asked[1].what, "fill the form");
    drop(asked);
    // Filling asks again, grant or not (item-reauth.md 5.4).
    let Response::Item { .. } = b.ok(Request::CardForFill {
        id: card_id,
        origin: shop.clone(),
    }) else {
        panic!()
    };
    let Response::Item { .. } = b.ok(Request::IdentityForFill {
        id: home_id,
        origin: shop.clone(),
    }) else {
        panic!()
    };
    assert_eq!(ask.asked.lock().unwrap().len(), 4);
}

/// Exporting the vault checks every marked item, once each within the grant.
#[test]
fn reauth_export_vault_checks_each_marked_item() {
    let dir = tempfile::tempdir().unwrap();
    let (sock, _d, ask) = reauth_daemon(dir.path());
    let mut c = C::new(&sock);
    init(&mut c);
    let a = put(&mut c, None, "Bank");
    let b = put(&mut c, None, "Mail");
    let _plain = put(&mut c, None, "Plain");
    c.ok(Request::SetItemReauth { id: a, on: true });
    c.ok(Request::SetItemReauth { id: b, on: true });

    let Response::Bytes(_) = c.ok(Request::ExportVault { snapshot: None }) else {
        panic!()
    };
    let Response::Bytes(_) = c.ok(Request::ExportVault { snapshot: None }) else {
        panic!()
    };
    let asked = ask.asked.lock().unwrap();
    assert_eq!(asked.len(), 2);
    assert!(asked.iter().all(|p| p.what == "export the whole vault"));
    let items: Vec<&str> = asked.iter().map(|p| p.item.as_str()).collect();
    assert!(items.contains(&"Bank") && items.contains(&"Mail"));
}

/// Sends check their source items before the records are released or changed.
#[test]
fn reauth_sends_check_their_source_items() {
    let dir = tempfile::tempdir().unwrap();
    let (sock, d, ask) = reauth_daemon(dir.path());
    let mut c = C::new(&sock);
    init(&mut c);
    let id = put(&mut c, None, "Bank");
    c.ok(Request::SetItemReauth { id, on: true });
    let sent = vault_ipc::SentSend {
        send_id: "s".repeat(22),
        created: 1,
        expires: u64::MAX,
        views: 1,
        note: "for the bank".into(),
        what: Some(vault_ipc::SentField {
            item: id,
            field: "password".into(),
        }),
    };

    c.ok(Request::SendsUpdate {
        add: vec![sent.clone()],
        remove: Vec::new(),
    });
    let Response::Sends(list) = c.ok(Request::Sends) else {
        panic!()
    };
    assert_eq!(list.len(), 1);
    // The grant covers the listing.
    assert_eq!(ask.asked.lock().unwrap().len(), 1);
    // A zero-length window: changing and showing each ask.
    d.lock().unwrap().set_reauth_window(0);
    c.ok(Request::SendsUpdate {
        add: vec![sent],
        remove: Vec::new(),
    });
    let Response::Sends(list) = c.ok(Request::Sends) else {
        panic!()
    };
    assert_eq!(list.len(), 1);
    let asked = ask.asked.lock().unwrap();
    assert_eq!(asked.len(), 3);
    assert_eq!(asked[0].what, "change the send");
    assert_eq!(asked[1].what, "change the send");
    assert_eq!(asked[2].what, "show the send");
    assert!(asked.iter().all(|p| p.item == "Bank"));
}

/// OpenPGP keys check "Ask again" before they sign or decrypt.
#[test]
fn reauth_pgp_keys_check_before_use() {
    let dir = tempfile::tempdir().unwrap();
    let (sock, d, ask) = reauth_daemon(dir.path());
    let mut c = C::new(&sock);
    init(&mut c);
    let Response::ItemSaved { id } = c.ok(Request::GeneratePgpKey {
        title: "mail".into(),
        user_id: "Mail <mail@example.com>".into(),
        post_quantum: false,
        confirm: false,
    }) else {
        panic!()
    };
    c.ok(Request::SetItemReauth { id, on: true });

    let Response::Bytes(sig) = c.ok(Request::PgpSign {
        id,
        data: b"data".to_vec(),
        armor: false,
        text: false,
    }) else {
        panic!()
    };
    assert!(!sig.is_empty());
    let Response::Bytes(ct) = c.ok(Request::PgpEncrypt {
        to_items: vec![id],
        to_certs: Vec::new(),
        data: Zeroizing::new(b"meet at noon".to_vec()),
        armor: false,
        sign_with: None,
    }) else {
        panic!()
    };
    // Signing again and decrypting are covered by the grant.
    let Response::Bytes(_) = c.ok(Request::PgpSign {
        id,
        data: b"data".to_vec(),
        armor: false,
        text: false,
    }) else {
        panic!()
    };
    let Response::Decrypted { plaintext, .. } = c.ok(Request::PgpDecrypt {
        message: ct.clone(),
    }) else {
        panic!()
    };
    assert_eq!(&*plaintext, b"meet at noon");
    assert_eq!(ask.asked.lock().unwrap().len(), 1);
    // A zero-length window: signing and decrypting each ask.
    d.lock().unwrap().set_reauth_window(0);
    let Response::Bytes(_) = c.ok(Request::PgpSign {
        id,
        data: b"data".to_vec(),
        armor: false,
        text: false,
    }) else {
        panic!()
    };
    let Response::Decrypted { plaintext, .. } = c.ok(Request::PgpDecrypt { message: ct }) else {
        panic!()
    };
    assert_eq!(&*plaintext, b"meet at noon");
    let asked = ask.asked.lock().unwrap();
    assert_eq!(asked.len(), 3);
    assert_eq!(asked[0].what, "sign data");
    assert_eq!(asked[1].what, "sign data");
    assert_eq!(asked[2].what, "decrypt with one of its keys");
    assert!(asked.iter().all(|p| p.item == "mail"));
}

/// A passkey sign-in checks "Ask again" after the passkey window, and the
/// grant then covers the next sign-in.
#[test]
fn reauth_passkey_sign_checks_after_the_window() {
    struct PasskeyReauthAsk {
        answers: Mutex<Vec<PasskeyAnswer>>,
        reauths: Mutex<Vec<ReauthPrompt>>,
    }
    impl Approver for PasskeyReauthAsk {
        fn approve(&self, _: &Prompt) -> Result<bool, String> {
            Ok(true)
        }
        fn passkey(&self, _: &PasskeyPrompt) -> Result<PasskeyAnswer, String> {
            self.answers
                .lock()
                .unwrap()
                .pop()
                .ok_or_else(|| "no window was expected".into())
        }
        fn reauth(&self, p: &ReauthPrompt) -> Result<UnlockMethod, String> {
            self.reauths.lock().unwrap().push(p.clone());
            Ok(pw())
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let (sock, d) = start_daemon(dir.path(), server::current_user(), Duration::from_secs(600));
    let ask = Arc::new(PasskeyReauthAsk {
        answers: Mutex::new(Vec::new()),
        reauths: Mutex::new(Vec::new()),
    });
    d.lock().unwrap().set_approver(ask.clone());
    let mut owner = C::new(&sock);
    init(&mut owner);
    owner.ok(Request::AddFido2Slot {
        password: s(PW),
        pin: None,
        require_uv: false,
        label: "blue key".into(),
    });
    let mut browser = C::new(&sock);
    let Response::Paired { token } = browser.ok(Request::Pair {
        client_name: "browser".into(),
        scope: ClientScope::Autofill,
        method: Some(pw()),
    }) else {
        panic!()
    };
    browser.token = Some(token);

    // The passkey window for the creation.
    ask.answers.lock().unwrap().push(PasskeyAnswer::Allow {
        account: 0,
        typed: None,
    });
    let Response::PasskeyMade { .. } = browser.ok(Request::PasskeyCreate {
        origin: "https://example.com".into(),
        rp_id: Some("example.com".into()),
        challenge: vec![1; 32],
        user_handle: b"handle-1".to_vec(),
        user_name: "alex@example.com".into(),
        user_display_name: "Alex".into(),
        algorithms: vec![-257, -7],
        exclude: vec![],
        verification: UserVerification::Preferred,
    }) else {
        panic!()
    };
    let Response::Items(items) = owner.ok(Request::ListItems) else {
        panic!()
    };
    let id = items[0].id;
    owner.ok(Request::SetItemReauth { id, on: true });

    let get = || Request::PasskeyGet {
        origin: "https://example.com".into(),
        rp_id: None,
        challenge: vec![2; 32],
        allow: vec![],
        verification: UserVerification::Required,
    };
    // The passkey window, then the re-auth check, then the signature.
    ask.answers.lock().unwrap().push(PasskeyAnswer::Allow {
        account: 0,
        typed: Some(s(PW)),
    });
    let Response::PasskeySigned { .. } = browser.ok(get()) else {
        panic!()
    };
    assert_eq!(ask.reauths.lock().unwrap().len(), 1);
    // The grant holds: the next sign-in only shows the passkey window.
    ask.answers.lock().unwrap().push(PasskeyAnswer::Allow {
        account: 0,
        typed: Some(s(PW)),
    });
    let Response::PasskeySigned { .. } = browser.ok(get()) else {
        panic!()
    };
    assert_eq!(ask.reauths.lock().unwrap().len(), 1);
}

/// With Windows Hello or Touch ID set up, the check offers it and the
/// `Hello` method verifies in place.
#[test]
fn reauth_presence_factor_and_hello() {
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    let allow = Arc::new(AtomicBool::new(true));
    let asked = Arc::new(AtomicU32::new(0));
    let mut hw = soft_hw();
    hw.presence = Some(Arc::new(SoftPresence {
        allow: allow.clone(),
        asked: asked.clone(),
    }));
    // Answer with Hello instead of the password.
    struct HelloAsk {
        asked: Mutex<Vec<ReauthPrompt>>,
    }
    impl Approver for HelloAsk {
        fn approve(&self, _: &Prompt) -> Result<bool, String> {
            Ok(true)
        }
        fn reauth(&self, p: &ReauthPrompt) -> Result<UnlockMethod, String> {
            self.asked.lock().unwrap().push(p.clone());
            Ok(UnlockMethod::Hello)
        }
    }
    let hello = Arc::new(HelloAsk {
        asked: Mutex::new(Vec::new()),
    });
    let dir = tempfile::tempdir().unwrap();
    let (sock, d) = start_daemon_with(
        dir.path(),
        server::current_user(),
        Duration::from_secs(600),
        hw,
    );
    d.lock().unwrap().set_approver(hello.clone());
    let mut c = C::new(&sock);
    init(&mut c);
    let id = put(&mut c, None, "Bank");
    c.ok(Request::SetItemReauth { id, on: true });

    let Response::Item { .. } = c.ok(Request::GetItem { id }) else {
        panic!()
    };
    let prompts = hello.asked.lock().unwrap();
    assert_eq!(prompts.len(), 1);
    assert_eq!(
        prompts[0].factors,
        vec![
            ReauthFactor::Password,
            ReauthFactor::Recovery,
            ReauthFactor::Presence
        ]
    );
    drop(prompts);
    // Hello verified in place.
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    // Declining fails the check.
    allow.store(false, Ordering::SeqCst);
    c.ok(Request::Lock);
    c.ok(Request::Unlock { method: pw() });
    assert!(c.err(Request::GetItem { id }).contains("Hello"));
}

/// The mark is set only through `SetItemReauth`: listings and details carry
/// it (the mobile app reads the same IPC), and a `PutItem` cannot touch the
/// reserved field behind it.
#[test]
fn reauth_toggle_and_reserved_field() {
    let dir = tempfile::tempdir().unwrap();
    let (sock, _d, ask) = reauth_daemon(dir.path());
    let mut c = C::new(&sock);
    init(&mut c);
    let id = put(&mut c, None, "Bank");

    // Unmarked: no check, and the summary says so.
    let Response::Items(items) = c.ok(Request::ListItems) else {
        panic!()
    };
    assert!(!items[0].reauth);
    let Response::Item { item, .. } = c.ok(Request::GetItem { id }) else {
        panic!()
    };
    assert!(!item.reauth());
    assert!(ask.asked.lock().unwrap().is_empty());

    // A `PutItem` cannot set or clear the mark: the reserved field is the
    // daemon's own.
    let mut edited = item.clone();
    edited.fields.push(vault_core::item::CustomField {
        name: vault_core::item::REAUTH_FIELD.into(),
        value: "1".into(),
        kind: vault_core::item::FieldKind::Text,
    });
    c.ok(Request::PutItem {
        id: Some(id),
        item: edited,
    });
    let Response::Items(items) = c.ok(Request::ListItems) else {
        panic!()
    };
    assert!(!items[0].reauth);

    // The toggle sets it: the summary shows it, the detail hides the
    // reserved field, and releases now check.
    c.ok(Request::SetItemReauth { id, on: true });
    let Response::Items(items) = c.ok(Request::ListItems) else {
        panic!()
    };
    assert!(items[0].reauth);
    let Response::Item { item, .. } = c.ok(Request::GetItem { id }) else {
        panic!()
    };
    assert!(
        !item
            .fields
            .iter()
            .any(|f| f.name == vault_core::item::REAUTH_FIELD)
    );
    assert_eq!(ask.asked.lock().unwrap().len(), 1);

    // Clearing it asks once more; then releases no longer check.
    c.ok(Request::SetItemReauth { id, on: false });
    let Response::Items(items) = c.ok(Request::ListItems) else {
        panic!()
    };
    assert!(!items[0].reauth);
    let Response::Item { .. } = c.ok(Request::GetItem { id }) else {
        panic!()
    };
    assert_eq!(ask.asked.lock().unwrap().len(), 2);
}

/// panic-lock.md 5.1, 5.2: a panic on one device locks the others through
/// the sync folder, even when the sender is locked; replays and forged
/// signals are refused.
#[test]
fn panic_on_one_device_locks_the_other() {
    let shared = tempfile::tempdir().unwrap();
    let synced = shared.path().join("vault.svault");
    let (dir_a, dir_b) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let long = Duration::from_secs(600);
    let mut a = C::new(&start(dir_a.path(), server::current_user(), long));
    let Response::Initialized { token, .. } = a.ok(Request::Init {
        password: s(PW),
        client_name: "cli".into(),
    }) else {
        unreachable!()
    };
    a.token = Some(token);
    set_sync(&mut a, Some(&synced));
    a.ok(Request::Lock);
    a.ok(Request::Unlock { method: pw() });
    let mine = devices(&mut a);
    assert_eq!(mine.len(), 1);
    assert!(mine[0].this_device);
    assert_eq!(mine[0].key_epoch, 0);
    assert_eq!(mine[0].last_seen % 86_400, 0);
    assert_eq!(mine[0].safety_code.len(), 29);

    // Renames: refused when empty, too long or with control characters.
    for bad in ["", "   ", "a\nb", &"x".repeat(65)] {
        a.err(Request::DeviceRename { name: bad.into() });
    }
    a.ok(Request::DeviceRename {
        name: "Work laptop".into(),
    });
    assert_eq!(devices(&mut a)[0].name, "Work laptop");
    a.err(Request::DeviceRename {
        name: "evil\u{202e}potpal".into(),
    });
    // The name stays across a lock.
    a.ok(Request::Lock);
    a.ok(Request::Unlock { method: pw() });
    assert_eq!(devices(&mut a)[0].name, "Work laptop");
    assert_eq!(devices(&mut a)[0].key_epoch, 0);

    // A second device joins through the folder and publishes its own.
    let mut b = C::new(&start(dir_b.path(), server::current_user(), long));
    assert!(set_sync(&mut b, Some(&synced)).initialized);
    let Response::Paired { token } = b.ok(Request::Pair {
        client_name: "cli".into(),
        scope: ClientScope::Full,
        method: Some(pw()),
    }) else {
        unreachable!()
    };
    b.token = Some(token);
    b.ok(Request::Lock);
    b.ok(Request::Unlock { method: pw() });
    sync_now(&mut a);
    let seen_by_a = devices(&mut a);
    assert_eq!(seen_by_a.len(), 2, "{seen_by_a:?}");
    assert_eq!(seen_by_a.iter().filter(|d| d.this_device).count(), 1);
    assert!(
        seen_by_a
            .iter()
            .any(|d| d.name == "Work laptop" && d.this_device)
    );
    let seen_by_b = devices(&mut b);
    assert_eq!(seen_by_b.len(), 2);
    assert!(
        seen_by_b
            .iter()
            .any(|d| d.name == "Work laptop" && !d.this_device)
    );

    // B is locked and panics: it can still sign with its standby key.
    b.ok(Request::Lock);
    let Response::Panicked { sent_to: Some(dir) } = b.ok(Request::Panic { all: true }) else {
        panic!()
    };
    assert!(status(&mut a).unlocked);
    let deadline = Instant::now() + Duration::from_secs(20);
    while status(&mut a).unlocked {
        assert!(Instant::now() < deadline, "A did not lock");
        std::thread::sleep(Duration::from_millis(200));
    }
    a.ok(Request::Unlock { method: pw() });

    // The same file again, a copy under a new name, and a forged one do
    // nothing.
    let file = std::fs::read_dir(&dir)
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    let bytes = std::fs::read(&file).unwrap();
    std::fs::write(Path::new(&dir).join("copy.sig"), &bytes).unwrap();
    let mut forged = bytes.clone();
    let at = forged.len() - 10;
    forged[at] ^= 1;
    std::fs::write(Path::new(&dir).join("forged.sig"), &forged).unwrap();
    std::thread::sleep(Duration::from_secs(7));
    assert!(status(&mut a).unlocked);
    let Response::Activity(log) = a.ok(Request::Activity { limit: 50 }) else {
        panic!()
    };
    let events: Vec<&str> = log.iter().map(|e| e.event.as_str()).collect();
    assert_eq!(
        events
            .iter()
            .filter(|e| **e == "panic-lock-received")
            .count(),
        1,
        "{events:?}"
    );
    assert!(events.contains(&"panic-signal-refused"), "{events:?}");

    // A local panic needs no sync and sends nothing.
    let Response::Panicked { sent_to } = a.ok(Request::Panic { all: false }) else {
        panic!()
    };
    assert!(sent_to.is_none());
    assert!(!status(&mut a).unlocked);
}

// --- Emergency sheet (docs/design/emergency-sheet.md sections 1, 4, 9) ---

/// A password generated at run time, strong enough for a first slot. No
/// literal passwords or recovery codes in these tests: the code comes from
/// the daemon, the password from the wordlist.
fn gen_pw() -> Secret {
    let mut rng = vault_core::OsRandom;
    vault_core::generator::generate_passphrase(&mut rng, vault_core::generator::wordlist(), 5, "-")
        .unwrap()
}

/// Inits a vault with a run-time password; returns the password and the
/// first recovery code.
fn init_vault(c: &mut C) -> (Secret, Secret) {
    let password = gen_pw();
    let Response::Initialized {
        recovery_code,
        token,
    } = c.ok(Request::Init {
        password: s(password.as_ref()),
        client_name: "sheet-test".into(),
    })
    else {
        panic!("expected Initialized")
    };
    c.token = Some(token);
    (password, recovery_code)
}

fn recovery_slots(c: &mut C) -> Vec<SlotId> {
    let Response::Slots(slots) = c.ok(Request::ListSlots) else {
        panic!("expected Slots")
    };
    slots
        .iter()
        .filter(|s| s.kind == "recovery")
        .map(|s| s.id)
        .collect()
}

/// Confirm: both codes open the vault until the confirm; after it only the
/// new one does, and the old slot is gone.
#[test]
fn emergency_sheet_confirm() {
    let dir = tempfile::tempdir().unwrap();
    let sock = start(dir.path(), server::current_user(), Duration::from_secs(600));
    let mut c = C::new(&sock);
    let (_pw, old_code) = init_vault(&mut c);
    let old_slots = recovery_slots(&mut c);
    assert_eq!(old_slots.len(), 1);

    // Begin: a new slot and a new code; the old slot stays until confirm.
    let Response::SlotAdded {
        id: new_slot,
        recovery_code: Some(new_code),
    } = c.ok(Request::RecoverySheetBegin {
        label: "kitchen drawer".into(),
    })
    else {
        panic!("expected SlotAdded")
    };
    assert_ne!(new_code.as_str(), old_code.as_str());
    // A second sheet cannot start while one waits.
    assert!(
        c.err(Request::RecoverySheetBegin { label: "x".into() })
            .contains("already waits")
    );
    assert_eq!(recovery_slots(&mut c).len(), 2);
    // The sheet's label is on the slot.
    let Response::Slots(slots) = c.ok(Request::ListSlots) else {
        panic!("expected Slots")
    };
    assert!(
        slots
            .iter()
            .any(|s| s.id == new_slot && s.label == "Emergency sheet: kitchen drawer")
    );
    // The activity log carries the event, and never the code.
    let Response::Activity(list) = c.ok(Request::Activity { limit: 10 }) else {
        panic!("expected Activity")
    };
    assert!(list.iter().any(|a| a.event == "recovery-sheet" && a.ok));

    // Both codes open the vault in between.
    c.ok(Request::Lock);
    c.ok(Request::Unlock {
        method: UnlockMethod::Recovery {
            code: old_code.clone(),
        },
    });
    c.ok(Request::Lock);
    c.ok(Request::Unlock {
        method: UnlockMethod::Recovery {
            code: new_code.clone(),
        },
    });

    // Confirm: there was no earlier sheet, so nothing is removed. The code
    // made with the vault must survive.
    c.ok(Request::RecoverySheetConfirm);
    assert_eq!(recovery_slots(&mut c), vec![old_slots[0], new_slot]);
    // A second sheet's confirm removes the first sheet's slot only.
    let Response::SlotAdded {
        id: third_slot,
        recovery_code: Some(third_code),
    } = c.ok(Request::RecoverySheetBegin {
        label: String::new(),
    })
    else {
        panic!("expected SlotAdded")
    };
    c.ok(Request::RecoverySheetConfirm);
    assert_eq!(recovery_slots(&mut c), vec![old_slots[0], third_slot]);

    // The first sheet's code is refused; the original and newest still open.
    c.ok(Request::Lock);
    assert!(
        c.err(Request::Unlock {
            method: UnlockMethod::Recovery { code: new_code },
        })
        .contains("wrong password or factor")
    );
    // The code made with the vault was never a sheet's: it still opens.
    c.ok(Request::Unlock {
        method: UnlockMethod::Recovery { code: old_code },
    });
    c.ok(Request::Lock);
    c.ok(Request::Unlock {
        method: UnlockMethod::Recovery { code: third_code },
    });
    // Confirming with nothing waiting is refused.
    assert!(
        c.err(Request::RecoverySheetConfirm)
            .contains("no emergency sheet")
    );
}

/// Abandon: removing or revoking the sheet's slot drops the pending sheet;
/// the old slot was never touched.
#[test]
fn emergency_sheet_abandon() {
    let dir = tempfile::tempdir().unwrap();
    let sock = start(dir.path(), server::current_user(), Duration::from_secs(600));
    let mut c = C::new(&sock);
    let (password, old_code) = init_vault(&mut c);
    let slots = recovery_slots(&mut c);
    assert_eq!(slots.len(), 1);
    let old_slot = slots[0];

    // Remove the sheet's slot: the sheet is abandoned, the old code works.
    let Response::SlotAdded { id: new_slot, .. } = c.ok(Request::RecoverySheetBegin {
        label: String::new(),
    }) else {
        panic!("expected SlotAdded")
    };
    c.ok(Request::RemoveSlot { slot: new_slot });
    assert!(
        c.err(Request::RecoverySheetConfirm)
            .contains("no emergency sheet")
    );
    c.ok(Request::Lock);
    c.ok(Request::Unlock {
        method: UnlockMethod::Recovery {
            code: old_code.clone(),
        },
    });

    // Revoke the sheet's slot: also abandoned.
    let Response::SlotAdded { id: new_slot2, .. } = c.ok(Request::RecoverySheetBegin {
        label: String::new(),
    }) else {
        panic!("expected SlotAdded")
    };
    let pw_slot: SlotId = match c.ok(Request::ListSlots) {
        Response::Slots(slots) => slots
            .iter()
            .find(|s| s.kind == "password")
            .map(|s| s.id)
            .unwrap(),
        _ => panic!(),
    };
    let Response::Revoked { removed, .. } = c.ok(Request::Revoke {
        keep: vec![
            (
                pw_slot,
                UnlockMethod::Password {
                    password: s(password.as_ref()),
                },
            ),
            (
                old_slot,
                UnlockMethod::Recovery {
                    code: old_code.clone(),
                },
            ),
        ],
    }) else {
        panic!("expected Revoked")
    };
    assert!(removed.contains(&new_slot2));
    assert!(
        c.err(Request::RecoverySheetConfirm)
            .contains("no emergency sheet")
    );
    // The old code still opens the vault.
    c.ok(Request::Lock);
    c.ok(Request::Unlock {
        method: UnlockMethod::Recovery { code: old_code },
    });
}

/// Lock in between: the pending sheet survives the lock; confirming while
/// locked is refused, and works after an unlock.
#[test]
fn emergency_sheet_lock_in_between() {
    let dir = tempfile::tempdir().unwrap();
    let sock = start(dir.path(), server::current_user(), Duration::from_secs(600));
    let mut c = C::new(&sock);
    let (_pw, old_code) = init_vault(&mut c);

    let Response::SlotAdded {
        id: _new_slot,
        recovery_code: Some(new_code),
    } = c.ok(Request::RecoverySheetBegin {
        label: String::new(),
    })
    else {
        panic!("expected SlotAdded")
    };
    c.ok(Request::Lock);
    // Locked: the sheet keeps waiting. Confirming needs the vault and is
    // refused; a new sheet cannot start while this one waits.
    assert!(
        c.err(Request::RecoverySheetConfirm)
            .contains("vault is locked")
    );
    assert!(
        c.err(Request::RecoverySheetBegin { label: "x".into() })
            .contains("already waits")
    );
    // Unlock with the new code, then confirm: the code made with the vault
    // is not a sheet's, so it stays.
    c.ok(Request::Unlock {
        method: UnlockMethod::Recovery {
            code: new_code.clone(),
        },
    });
    c.ok(Request::RecoverySheetConfirm);
    assert_eq!(recovery_slots(&mut c).len(), 2);
    c.ok(Request::Lock);
    c.ok(Request::Unlock {
        method: UnlockMethod::Recovery { code: old_code },
    });
    c.ok(Request::Lock);
    c.ok(Request::Unlock {
        method: UnlockMethod::Recovery { code: new_code },
    });
}
