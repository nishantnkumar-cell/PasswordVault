//! End-to-end: a real daemon on a real Unix socket or named pipe, with software stand-ins
//! for the FIDO2 key and the TPM.

use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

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
    Approver, Field, PairPrompt, PasskeyAnswer, PasskeyAsk, PasskeyPrompt, Prompt,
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

// ---- Revoke device (docs/design/device-management.md 4.2) ----

/// A new vault on `c`, with its recovery code.
fn init_with_code(c: &mut C) -> String {
    let Response::Initialized {
        token,
        recovery_code,
    } = c.ok(Request::Init {
        password: s(PW),
        client_name: "cli".into(),
    })
    else {
        unreachable!()
    };
    c.token = Some(token);
    recovery_code.to_string()
}

/// A second device joining the vault through the shared folder, unlocked
/// once more so that it publishes its registry record.
fn join_folder(dir: &Path, synced: &Path) -> C {
    let mut c = C::new(&start(
        dir,
        server::current_user(),
        Duration::from_secs(600),
    ));
    assert!(set_sync(&mut c, Some(synced)).initialized);
    let Response::Paired { token } = c.ok(Request::Pair {
        client_name: "cli".into(),
        scope: ClientScope::Full,
        method: Some(pw()),
    }) else {
        unreachable!()
    };
    c.token = Some(token);
    c.ok(Request::Lock);
    c.ok(Request::Unlock { method: pw() });
    c
}

fn slot_of(c: &mut C, kind: &str) -> SlotId {
    let Response::Slots(slots) = c.ok(Request::ListSlots) else {
        unreachable!()
    };
    slots.iter().find(|s| s.kind == kind).unwrap().id
}

/// The vault's own secret and the recovery code: the strong authentication
/// a revoke needs on a vault without a hardware factor. Credentials are not
/// `Clone`, so this makes them afresh for each request.
fn strong(c: &mut C, code: &str) -> impl Fn() -> Vec<(SlotId, UnlockMethod)> + use<> {
    let (p, r) = (slot_of(c, "password"), slot_of(c, "recovery"));
    let code = code.to_owned();
    move || vec![(p, pw()), (r, UnlockMethod::Recovery { code: s(&code) })]
}

fn my_id(c: &mut C) -> u64 {
    devices(c).into_iter().find(|d| d.this_device).unwrap().id
}

fn device_of(c: &mut C, id: u64) -> vault_ipc::DeviceInfo {
    devices(c).into_iter().find(|d| d.id == id).unwrap()
}

fn state_of(c: &mut C, id: u64) -> String {
    device_of(c, id).state
}

fn plan(c: &mut C, device: u64, keep: Vec<(SlotId, UnlockMethod)>) -> vault_ipc::RevokePlan {
    match c.ok(Request::DeviceRevoke {
        device,
        keep,
        reason: 1,
    }) {
        Response::RevokePlan(p) => p,
        _ => unreachable!(),
    }
}

fn finish(c: &mut C, device: u64, keep: Vec<(SlotId, UnlockMethod)>) -> vault_ipc::RevokeReport {
    match c.ok(Request::DeviceRevokeFinish { device, keep }) {
        Response::DeviceRevoked(r) => r,
        _ => unreachable!(),
    }
}

/// Design 4.2 and 9: three devices; A revokes D. Refused on D itself, with
/// the vault secret alone, and for an unknown device; then D is settled
/// revoked everywhere, the vault key rotated, items marked as exposed, and
/// D's old copy (with what it wrote since, a counter-revoke included)
/// refused.
#[test]
fn revoking_a_device_cuts_it_off_and_refuses_its_copies() {
    let shared = tempfile::tempdir().unwrap();
    let synced = shared.path().join("vault.svault");
    let (dir_a, dir_b, dir_d) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let mut a = C::new(&start(
        dir_a.path(),
        server::current_user(),
        Duration::from_secs(600),
    ));
    let code = init_with_code(&mut a);
    a.ok(Request::PutItem {
        id: None,
        item: login("Bank", "https://bank.example.com"),
    });
    set_sync(&mut a, Some(&synced));
    relock(&mut a, PW);
    let mut b = join_folder(dir_b.path(), &synced);
    let mut d = join_folder(dir_d.path(), &synced);
    converge(&mut b, &mut a, |a| devices(a).len() >= 2);
    converge(&mut d, &mut a, |a| devices(a).len() == 3);
    let (a_id, b_id, d_id) = (my_id(&mut a), my_id(&mut b), my_id(&mut d));
    assert!(devices(&mut a).iter().all(|x| x.state == "active"));

    // Revoking the device you are on is refused (design 8).
    let keep = strong(&mut d, &code);
    let m = d.err(Request::DeviceRevoke {
        device: d_id,
        keep: keep(),
        reason: 1,
    });
    assert!(m.contains("this device"), "{m}");
    // The vault secret alone is not enough (design 2, 4.2 step 1).
    let pw_slot = slot_of(&mut a, "password");
    let m = a.err(Request::DeviceRevoke {
        device: d_id,
        keep: vec![(pw_slot, pw())],
        reason: 1,
    });
    assert!(m.contains("second factor"), "{m}");
    // Nor a wrong recovery code, nor a recovery code alone.
    let rc_slot = slot_of(&mut a, "recovery");
    let bad: String = code
        .chars()
        .map(|c| {
            if c == 'A' {
                'B'
            } else if c.is_alphanumeric() {
                'A'
            } else {
                c
            }
        })
        .collect();
    a.err(Request::DeviceRevoke {
        device: d_id,
        keep: vec![
            (pw_slot, pw()),
            (rc_slot, UnlockMethod::Recovery { code: s(&bad) }),
        ],
        reason: 1,
    });
    let m = a.err(Request::DeviceRevoke {
        device: d_id,
        keep: vec![(rc_slot, UnlockMethod::Recovery { code: s(&code) })],
        reason: 1,
    });
    assert!(m.contains("password"), "{m}");
    // An unknown device, and a reason that is not one.
    let keep = strong(&mut a, &code);
    a.err(Request::DeviceRevoke {
        device: 0x1234,
        keep: keep(),
        reason: 1,
    });
    a.err(Request::DeviceRevoke {
        device: d_id,
        keep: keep(),
        reason: 4,
    });
    assert!(devices(&mut a).iter().all(|x| x.state == "active"));
    // Finishing a revoke that was never started is refused.
    a.err(Request::DeviceRevokeFinish {
        device: d_id,
        keep: keep(),
    });

    // Steps 1 and 2: settled at once.
    let p = plan(&mut a, d_id, keep());
    assert!(!p.disputed);
    assert_eq!(p.cloud_device, None);
    assert!(p.collections.is_empty());
    let info = device_of(&mut a, d_id);
    assert_eq!(info.state, "revoked");
    assert!(info.revoke_note.unwrap().contains("not finished"));
    assert_eq!(state_of(&mut a, a_id), "active");

    // D learns of it (the records are still under the old key). Settled:
    // it cannot answer with a counter-revoke (review 5a), so it cannot
    // block the rotation either (5c). D is offline from now on.
    converge(&mut a, &mut d, |d| state_of(d, d_id) == "revoked");
    set_sync(&mut d, None);
    let keep_d = strong(&mut d, &code);
    let m = d.err(Request::DeviceRevoke {
        device: a_id,
        keep: keep_d(),
        reason: 1,
    });
    assert!(m.contains("itself revoked"), "{m}");
    assert_eq!(state_of(&mut d, a_id), "active");
    put(&mut d, None, "Written by D");

    // Step 3 needs the ticket of the authenticated revoke (review, low).
    let m = a.err(Request::DeviceRevokeServer {
        device: d_id,
        ticket: [0; 32],
        own_removed: true,
        stored: Vec::new(),
        replaced: Vec::new(),
        admin_replaced: false,
    });
    assert!(m.contains("not authenticated"), "{m}");
    a.ok(Request::DeviceRevokeServer {
        device: d_id,
        ticket: p.ticket,
        own_removed: true,
        stored: Vec::new(),
        replaced: Vec::new(),
        admin_replaced: false,
    });
    let r = finish(&mut a, d_id, keep());
    assert!(!r.unfinished);
    assert!(r.removed.is_empty());
    assert!(r.items_marked >= 1);
    assert!(r.not_done.iter().any(|n| n.contains("notice")));
    // Folder sync: no server access is claimed removed (review 7).
    assert!(r.not_done.iter().any(|n| n.contains("cloud sync is off")));
    assert_eq!(device_of(&mut a, d_id).revoke_note, None);
    // The kept slots open the new key.
    relock(&mut a, PW);
    let Response::Slots(slots) = a.ok(Request::ListSlots) else {
        unreachable!()
    };
    assert_eq!(slots.len(), 2);

    // The marks show on the health page, not as fields of the item.
    let Response::Health(h) = a.ok(Request::Health) else {
        unreachable!()
    };
    assert_eq!(h.exposed.len(), 1);
    assert_eq!(h.exposed[0].title, "Bank");
    let Response::Item { item, .. } = a.ok(Request::GetItem {
        id: h.exposed[0].id,
    }) else {
        unreachable!()
    };
    assert!(item.fields.is_empty());

    // D's old copy, with its counter-revoke and new item, comes back as a
    // conflict copy and as the synced file itself: refused (retired key).
    std::fs::copy(
        dir_d.path().join("data/vault.svault"),
        shared.path().join("vault (1).svault"),
    )
    .unwrap();
    sync_now(&mut a);
    assert!(!titles(&mut a).contains(&"Written by D".to_owned()));
    assert_eq!(state_of(&mut a, a_id), "active");
    assert_eq!(state_of(&mut a, d_id), "revoked");
    std::fs::remove_file(shared.path().join("vault (1).svault")).unwrap();
    let good = std::fs::read(&synced).unwrap();
    std::fs::copy(dir_d.path().join("data/vault.svault"), &synced).unwrap();
    let err = sync_now(&mut a).error.unwrap_or_default();
    assert!(err.contains("revoked"), "{err}");
    assert!(!titles(&mut a).contains(&"Written by D".to_owned()));
    std::fs::write(&synced, &good).unwrap();

    // B takes the new key at its next unlock and agrees: D revoked, A and B
    // active.
    b.ok(Request::Lock);
    b.ok(Request::Unlock { method: pw() });
    converge(&mut a, &mut b, |b| state_of(b, d_id) == "revoked");
    assert_eq!(state_of(&mut b, a_id), "active");
    assert_eq!(state_of(&mut b, b_id), "active");
}

/// Design 4.2 step 2 and 4.5: A and B revoke each other before either sees
/// the other's records. Once synced both are disputed and a third device
/// rotates nothing. The dispute can always be resolved with strong
/// authentication (review 5d), here from A, which is itself in it.
#[test]
fn a_counter_revoke_makes_a_dispute_and_nothing_rotates() {
    let shared = tempfile::tempdir().unwrap();
    let synced = shared.path().join("vault.svault");
    let (dir_a, dir_b, dir_c) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let mut a = C::new(&start(
        dir_a.path(),
        server::current_user(),
        Duration::from_secs(600),
    ));
    let code = init_with_code(&mut a);
    set_sync(&mut a, Some(&synced));
    relock(&mut a, PW);
    let mut b = join_folder(dir_b.path(), &synced);
    let mut c = join_folder(dir_c.path(), &synced);
    converge(&mut b, &mut a, |a| devices(a).len() >= 2);
    converge(&mut c, &mut a, |a| devices(a).len() == 3);
    converge(&mut a, &mut b, |b| devices(b).len() == 3);
    converge(&mut a, &mut c, |c| devices(c).len() == 3);
    let (a_id, b_id) = (my_id(&mut a), my_id(&mut b));

    // Both offline, each revokes the other.
    set_sync(&mut a, None);
    set_sync(&mut b, None);
    let keep = strong(&mut a, &code);
    assert!(!plan(&mut a, b_id, keep()).disputed);
    let keep_b = strong(&mut b, &code);
    assert!(!plan(&mut b, a_id, keep_b()).disputed);
    set_sync(&mut a, Some(&synced));
    set_sync(&mut b, Some(&synced));
    converge(&mut b, &mut a, |a| state_of(a, a_id) == "disputed");
    assert_eq!(state_of(&mut a, b_id), "disputed");
    converge(&mut a, &mut c, |c| state_of(c, b_id) == "disputed");
    assert_eq!(state_of(&mut c, a_id), "disputed");

    // C, with no revoke of its own under way, rotates nothing.
    let keep_c = strong(&mut c, &code);
    let m = c.err(Request::DeviceRevokeFinish {
        device: b_id,
        keep: keep_c(),
    });
    assert!(m.contains("no revoke"), "{m}");

    // A resolves: B revoked. A cannot decide about itself, nor without a
    // second factor, nor about a device that is not disputed.
    let pw_slot = slot_of(&mut a, "password");
    let m = a.err(Request::DeviceResolve {
        decisions: vec![(a_id, true)],
        keep: keep(),
    });
    assert!(m.contains("itself"), "{m}");
    let m = a.err(Request::DeviceResolve {
        decisions: vec![(b_id, false)],
        keep: vec![(pw_slot, pw())],
    });
    assert!(m.contains("second factor"), "{m}");
    let c_id = my_id(&mut c);
    a.err(Request::DeviceResolve {
        decisions: vec![(c_id, true)],
        keep: keep(),
    });
    a.ok(Request::DeviceResolve {
        decisions: vec![(b_id, false)],
        keep: keep(),
    });
    assert_eq!(state_of(&mut a, b_id), "revoked");
    assert_eq!(state_of(&mut a, a_id), "active");
    converge(&mut a, &mut c, |c| state_of(c, b_id) == "revoked");
    assert_eq!(state_of(&mut c, a_id), "active");
    // A finishes its revoke of B.
    let p = plan(&mut a, b_id, keep());
    assert!(!p.disputed);
    a.ok(Request::DeviceRevokeServer {
        device: b_id,
        ticket: p.ticket,
        own_removed: true,
        stored: Vec::new(),
        replaced: Vec::new(),
        admin_replaced: false,
    });
    assert!(!finish(&mut a, b_id, keep()).unfinished);
}

/// Review blockers 3 and 4: D, holding the vault key, files a record under
/// B's id with a key of its own and signs a decision keeping itself "as
/// B"; and floods records under another signer. A refuses the records
/// under the changed key (it pinned B's key when it first saw it), keeps D
/// revoked, and never shows a device the flood names as active.
#[test]
fn records_under_a_swapped_key_or_a_flood_do_not_undo_a_revoke() {
    use vault_core::device::{DeviceKey, StandbyKey};
    use vault_core::registry::{DeviceRecord, Platform, setting_name};
    use vault_core::revocation::{Auth, DeviceDecision, Verdict, decision_name, revocation_name};
    let rng = &mut vault_core::OsRandom;
    let shared = tempfile::tempdir().unwrap();
    let synced = shared.path().join("vault.svault");
    let (dir_a, dir_b, dir_d) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let mut a = C::new(&start(
        dir_a.path(),
        server::current_user(),
        Duration::from_secs(600),
    ));
    let code = init_with_code(&mut a);
    set_sync(&mut a, Some(&synced));
    relock(&mut a, PW);
    let mut b = join_folder(dir_b.path(), &synced);
    let mut d = join_folder(dir_d.path(), &synced);
    converge(&mut b, &mut a, |a| devices(a).len() >= 2);
    converge(&mut d, &mut a, |a| devices(a).len() == 3);
    let (a_id, b_id, d_id) = (my_id(&mut a), my_id(&mut b), my_id(&mut d));
    set_sync(&mut b, None);
    set_sync(&mut d, None);

    let keep = strong(&mut a, &code);
    let p = plan(&mut a, d_id, keep());
    assert_eq!(state_of(&mut a, d_id), "revoked");

    // D's forgery, in a copy under the current key (D still had it).
    let mut v = open_file(&dir_a.path().join("data/vault.svault"));
    v.set_device(d_id);
    let dk = DeviceKey::generate(rng).unwrap();
    let rec = DeviceRecord {
        device_id: b_id,
        name: "B".into(),
        platform: Platform::Linux,
        created: 0,
        device_pub: dk.public(),
        standby_pub: StandbyKey::generate(rng).unwrap().public(),
        key_epoch: 7,
        cloud_device: None,
        local_slots: Vec::new(),
        last_seen: 0,
    };
    v.set_setting(&setting_name(b_id), Some(&rec.sign(&dk).unwrap()))
        .unwrap();
    let keep_d = DeviceDecision {
        target: d_id,
        verdict: Verdict::Keep,
        epoch: 5,
        settles: vec![(a_id, 1)],
        decider: b_id,
        at: 0,
        auth: Auth::Hardware,
    };
    v.set_setting(
        &decision_name(d_id, b_id),
        Some(&keep_d.sign(&dk).unwrap()),
    )
    .unwrap();
    // A flood under a made-up signer naming A and B.
    let flooder = 0x0f0f_0f0f_0f0f_0f0f;
    for i in 0..300u64 {
        let target = if i == 0 { a_id } else { 0x1000 + i };
        v.set_setting(&revocation_name(target, flooder), Some(b"junk"))
            .unwrap();
    }
    std::fs::write(
        shared.path().join("vault (1).svault"),
        v.to_bytes(rng).unwrap(),
    )
    .unwrap();
    sync_now(&mut a);
    assert!(
        open_file(&dir_a.path().join("data/vault.svault"))
            .setting(&decision_name(d_id, b_id))
            .is_some(),
        "the forged copy was merged"
    );
    assert_eq!(state_of(&mut a, d_id), "revoked");
    // Named by the flood: never active.
    assert_eq!(state_of(&mut a, a_id), "disputed");
    // The revoke still finishes.
    a.ok(Request::DeviceRevokeServer {
        device: d_id,
        ticket: p.ticket,
        own_removed: true,
        stored: Vec::new(),
        replaced: Vec::new(),
        admin_replaced: false,
    });
    assert!(!finish(&mut a, d_id, keep()).unfinished);
}

/// Design 8: a revoke interrupted after step 2 (here: the vault locked, as
/// after a crash) is listed as unfinished and resumes without new records;
/// an unreachable server leaves the key rotated and the server part listed
/// until a later run finishes it; a second revoke waits for the first.
#[test]
fn an_interrupted_revoke_resumes() {
    let shared = tempfile::tempdir().unwrap();
    let synced = shared.path().join("vault.svault");
    let (dir_a, dir_d, dir_e) = (
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
        tempfile::tempdir().unwrap(),
    );
    let mut a = C::new(&start(
        dir_a.path(),
        server::current_user(),
        Duration::from_secs(600),
    ));
    let code = init_with_code(&mut a);
    put(&mut a, None, "Note");
    set_sync(&mut a, Some(&synced));
    relock(&mut a, PW);
    let mut d = join_folder(dir_d.path(), &synced);
    let mut e = join_folder(dir_e.path(), &synced);
    converge(&mut d, &mut a, |a| devices(a).len() >= 2);
    converge(&mut e, &mut a, |a| devices(a).len() == 3);
    let (a_id, d_id, e_id) = (my_id(&mut a), my_id(&mut d), my_id(&mut e));
    set_sync(&mut d, None);
    set_sync(&mut e, None);

    let keep = strong(&mut a, &code);
    plan(&mut a, d_id, keep());
    let record = |dir: &Path| {
        open_file(&dir.join("data/vault.svault"))
            .setting(&vault_core::revocation::revocation_name(d_id, a_id))
            .unwrap()
            .to_vec()
    };
    let first = record(dir_a.path());
    // "Crash": everything in memory is gone.
    relock(&mut a, PW);
    assert!(
        device_of(&mut a, d_id)
            .revoke_note
            .unwrap()
            .contains("server access")
    );
    // Another revoke waits.
    let m = a.err(Request::DeviceRevoke {
        device: e_id,
        keep: keep(),
        reason: 2,
    });
    assert!(m.contains("not finished"), "{m}");
    // Resumed: the same records (signatures are deterministic, so a new
    // record would differ only by its epoch and time).
    std::thread::sleep(Duration::from_millis(1100));
    let p = plan(&mut a, d_id, keep());
    assert!(!p.own_removed);
    assert_eq!(record(dir_a.path()), first);

    // The server cannot be reached: the keys still change.
    a.ok(Request::DeviceRevokeServer {
        device: d_id,
        ticket: p.ticket,
        own_removed: false,
        stored: Vec::new(),
        replaced: Vec::new(),
        admin_replaced: false,
    });
    let r = finish(&mut a, d_id, keep());
    assert!(r.unfinished);
    assert_eq!(r.items_marked, 1);
    assert!(
        device_of(&mut a, d_id)
            .revoke_note
            .unwrap()
            .contains("server access not yet removed")
    );
    // Later the server answers: only the server part is left, nothing is
    // marked or rotated twice.
    let p = plan(&mut a, d_id, keep());
    assert!(!p.own_removed);
    a.ok(Request::DeviceRevokeServer {
        device: d_id,
        ticket: p.ticket,
        own_removed: true,
        stored: Vec::new(),
        replaced: Vec::new(),
        admin_replaced: false,
    });
    let r = finish(&mut a, d_id, keep());
    assert!(!r.unfinished);
    assert_eq!(r.items_marked, 0);
    assert!(r.removed.is_empty());
    assert_eq!(device_of(&mut a, d_id).revoke_note, None);
    // Now E can be revoked; that revoke can be given up (review 6): the
    // note goes, the records stay.
    assert!(!plan(&mut a, e_id, keep()).disputed);
    assert!(device_of(&mut a, e_id).revoke_note.is_some());
    a.ok(Request::DeviceRevokeAbandon { device: e_id });
    assert_eq!(device_of(&mut a, e_id).revoke_note, None);
    assert_eq!(state_of(&mut a, e_id), "revoked");
    a.err(Request::DeviceRevokeAbandon { device: e_id });
}

/// Design 4.2 steps 3 and 6: the person's access to an owned shared
/// collection is replaced (only by one to the same mailbox), and its key is
/// rotated; the sharing identity is listed as not replaced.
#[test]
fn a_revoke_replaces_collection_access_and_rotates_owned_collections() {
    let shared = tempfile::tempdir().unwrap();
    let synced = shared.path().join("vault.svault");
    let (dir_a, dir_d) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    let mut a = C::new(&start(
        dir_a.path(),
        server::current_user(),
        Duration::from_secs(600),
    ));
    let code = init_with_code(&mut a);
    let Response::SharingCard { fingerprint, .. } = a.ok(Request::SharingIdentity {
        name: Some("Alex".into()),
    }) else {
        unreachable!()
    };
    let Response::Collections(cs) = a.ok(Request::CollectionCreate {
        name: "Family".into(),
        device: mailbox_access("00000000000000aa"),
    }) else {
        unreachable!()
    };
    let cid = cs[0].id;
    let wifi = put(&mut a, None, "Home wifi");
    a.ok(Request::MoveItem {
        id: wifi,
        to: Some(cid),
    });
    set_sync(&mut a, Some(&synced));
    relock(&mut a, PW);
    let mut d = join_folder(dir_d.path(), &synced);
    converge(&mut d, &mut a, |a| devices(a).len() == 2);
    let d_id = my_id(&mut d);
    let hex = data_encoding::HEXLOWER.encode(&cid);
    let copy = dir_a
        .path()
        .join("data/shared")
        .join(&hex)
        .join("cloud/vault.svault");
    let before = std::fs::read(&copy).unwrap();

    let keep = strong(&mut a, &code);
    let p = plan(&mut a, d_id, keep());
    assert_eq!(p.collections.len(), 1);
    let c = &p.collections[0];
    assert!(c.owner);
    assert_eq!(c.id, cid);
    assert!(c.access == mailbox_access("00000000000000aa"));
    assert_eq!(c.access_name, vault_ipc::member_access_name(&fingerprint));
    assert_eq!(c.members.len(), 1);
    assert_eq!(c.members[0], c.access_name);

    // A new access to another mailbox is refused.
    let mut elsewhere = mailbox_access("00000000000000cc");
    elsewhere.mailbox = "fedcba9876543210fedcba9876543210".into();
    a.err(Request::DeviceRevokeServer {
        device: d_id,
        ticket: p.ticket,
        own_removed: true,
        stored: vec![(cid, elsewhere)],
        replaced: Vec::new(),
        admin_replaced: false,
    });
    a.ok(Request::DeviceRevokeServer {
        device: d_id,
        ticket: p.ticket,
        own_removed: true,
        stored: vec![(cid, mailbox_access("00000000000000cc"))],
        replaced: Vec::new(),
        admin_replaced: false,
    });
    assert_eq!(
        collections(&mut a)[0].device.as_ref().unwrap().device,
        "00000000000000cc"
    );
    // Stored but the old access not yet deleted: still listed as to do.
    let p = plan(&mut a, d_id, keep());
    assert_eq!(p.collections.len(), 1);
    assert!(p.collections[0].access == mailbox_access("00000000000000cc"));
    a.ok(Request::DeviceRevokeServer {
        device: d_id,
        ticket: p.ticket,
        own_removed: false,
        stored: Vec::new(),
        replaced: vec![cid],
        admin_replaced: false,
    });
    assert!(plan(&mut a, d_id, keep()).collections.is_empty());
    let r = finish(&mut a, d_id, keep());
    assert!(!r.unfinished);
    assert_eq!(r.collections_rotated, ["Family"]);
    assert!(r.not_done.iter().any(|n| n.contains("sharing identity")));
    // Still readable, under a new key: the old copy no longer merges.
    assert!(titles(&mut a).contains(&"Home wifi".to_owned()));
    let after = std::fs::read(&copy).unwrap();
    assert_ne!(before, after);
    let me = {
        let v = open_file(&dir_a.path().join("data/vault.svault"));
        let raw = v
            .setting(vaultd::shared::IDENTITY_SETTING)
            .unwrap()
            .to_vec();
        let st: vaultd::shared::IdentitySetting = postcard::from_bytes(&raw).unwrap();
        vault_core::identity::Identity::from_seed(st.seed)
    };
    let old = vault_core::ParsedVault::parse(&before)
        .unwrap()
        .unlock_member(&me)
        .unwrap();
    let mut new = vault_core::ParsedVault::parse(&after)
        .unwrap()
        .unlock_member(&me)
        .unwrap();
    assert_eq!(
        new.merge(
            &mut vault_core::OsRandom,
            &old,
            &vault_core::item::ItemMerge
        )
        .err(),
        Some(vault_core::Error::RetiredKey)
    );
    // The new access went where `vault-sync` reads it.
    let file = std::fs::read_to_string(
        dir_a
            .path()
            .join("data/shared")
            .join(&hex)
            .join("cloud")
            .join(vault_ipc::CLOUD_DEVICE_FILE),
    )
    .unwrap();
    assert!(file.contains("00000000000000cc"));
}

/// Design 3.3: a device's registry record names its id on the vault's own
/// mailbox once cloud sync is attached, so a revoke can remove it.
#[test]
fn the_registry_record_carries_the_cloud_device_id() {
    let dir = tempfile::tempdir().unwrap();
    let mut a = C::new(&start(
        dir.path(),
        server::current_user(),
        Duration::from_secs(600),
    ));
    init(&mut a);
    relock(&mut a, PW);
    let id = my_id(&mut a);
    let access = mailbox_access("00000000000000aa");
    a.ok(Request::CloudSet {
        settings: Some(vault_ipc::CloudSettings {
            server: access.server.clone(),
            mailbox: access.mailbox.clone(),
            account_id: String::new(),
            worker: String::new(),
            admin_key: s("admin"),
            api_token: None,
            ca_cert: None,
        }),
    });
    a.ok(Request::CloudAttach {
        device: Some(access),
        file: None,
    });
    let v = open_file(&dir.path().join("data/vault.svault"));
    let name = vault_core::registry::setting_name(id);
    let r = vault_core::registry::DeviceRecord::open(&name, v.setting(&name).unwrap()).unwrap();
    assert_eq!(r.cloud_device.as_deref(), Some("00000000000000aa"));
}
