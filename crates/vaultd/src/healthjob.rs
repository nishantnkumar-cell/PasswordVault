//! The slow half of `Request::Health` (docs/design/vault-health.md): strength
//! checks and offline breach lookups over the decrypted logins. It runs after
//! the daemon lock is released, so other requests (`vault status`, autofill)
//! are not held up, and always on one long-lived worker thread, so the
//! allocations of every run land in the same malloc arena and are reused
//! rather than spread over arenas that never shrink.

use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use vault_core::health::{self, Reason};
use vault_core::item::ItemData;
use vault_core::{ItemId, OsRandom};
use vault_ipc::{BreachState, HealthItem, HealthReport, Response};

use crate::daemon::judged;
use crate::server::Shared;

/// The decrypted logins of one health run. `ItemData` wipes its secrets when
/// dropped, wherever that happens.
pub struct HealthJob {
    pub(crate) logins: Vec<(ItemId, ItemData)>,
    pub(crate) dir: PathBuf,
}

impl HealthJob {
    /// Do the analysis on the calling thread.
    pub fn run(self) -> HealthReport {
        let HealthJob { logins, dir } = self;
        let changed: Vec<u64> = logins
            .iter()
            .map(|(_, it)| {
                it.password_history()
                    .first()
                    .map_or(it.modified, |(t, _)| *t)
            })
            .collect();
        let input: Vec<health::Login<'_>> = logins
            .iter()
            .zip(&changed)
            .map(|((_, it), c)| health::Login {
                title: &it.title,
                password: &it.password,
                changed: *c,
                has_totp: it.totp.is_some(),
                has_url: !it.urls.is_empty(),
            })
            .collect();
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let r = health::analyze(&input, now, &mut |p, title| {
            zxcvbn::zxcvbn(judged(p), &[title]).score() < zxcvbn::Score::Three
        });
        // The offline breach list: every lookup is a local file read; no
        // password, hash or prefix leaves this process.
        let mut breached: Vec<usize> = Vec::new();
        let breach = match crate::breach::open(&dir) {
            Ok(None) => BreachState::NotInstalled,
            Err(e) => BreachState::Unusable(e),
            Ok(Some(inst)) => {
                let state = inst.state();
                // Each lookup reads a few 4 KiB blocks that the page cache
                // has just been told to forget, so they come from disk. They
                // are independent, so several threads ask at once.
                let passwords: Vec<(usize, &str)> = input
                    .iter()
                    .enumerate()
                    .filter(|(_, l)| !l.password.is_empty())
                    .map(|(i, l)| (i, l.password))
                    .collect();
                let found = lookups(&inst, &passwords);
                inst.drop_cache();
                match found {
                    Ok(hits) => {
                        breached = hits;
                        state
                    }
                    Err(e) => BreachState::Unusable(e),
                }
            }
        };
        let twofa: Vec<usize> = logins
            .iter()
            .enumerate()
            .filter(|(_, (_, it))| {
                it.totp.is_none()
                    && it
                        .urls
                        .iter()
                        .any(|u| vault_core::twofa::supports_totp(&u.url))
            })
            .map(|(i, _)| i)
            .collect();
        drop(input);
        let name = |i: &usize| HealthItem {
            id: logins[*i].0,
            title: logins[*i].1.title.clone(),
            change_url: logins[*i]
                .1
                .urls
                .first()
                .and_then(|u| vault_core::twofa::change_password_url(&u.url)),
        };
        let list = |v: &[usize]| v.iter().map(name).collect::<Vec<_>>();
        // The decrypted items are wiped when `logins` drops at the end.
        // What the person dismissed on an item is left out.
        let keep = |v: &[usize], reason: Reason| {
            v.iter()
                .copied()
                .filter(|&i| !reason.is_dismissed(&logins[i].1))
                .collect::<Vec<_>>()
        };
        let shown = |v: &[usize], reason: Reason| list(&keep(v, reason));
        HealthReport {
            checked: u32::try_from(logins.len()).unwrap_or(u32::MAX),
            reused: r
                .reused
                .iter()
                .map(|g| keep(g, Reason::Reused))
                .filter(|g| g.len() > 1)
                .map(|g| list(&g))
                .collect(),
            weak: shown(&r.weak, Reason::Weak),
            old: shown(&r.old, Reason::Old),
            no_code: shown(&r.no_code, Reason::TwoStep),
            breached: shown(&breached, Reason::Breached),
            twofa: shown(&twofa, Reason::TwoStep),
            breach,
        }
    }
}

/// Look every password up in the breach list; the logins that hit, in order.
fn lookups(
    inst: &crate::breach::Installed,
    passwords: &[(usize, &str)],
) -> Result<Vec<usize>, String> {
    let threads = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .min(8);
    let per = passwords.len().div_ceil(threads).max(64);
    let one = |part: &[(usize, &str)]| -> Result<Vec<usize>, String> {
        let mut rng = OsRandom;
        let mut hits = Vec::new();
        for &(i, p) in part {
            if inst
                .checker
                .likely_breached(p, &mut rng)
                .map_err(|e| e.to_string())?
            {
                hits.push(i);
            }
        }
        Ok(hits)
    };
    let mut all = Vec::new();
    std::thread::scope(|s| {
        let handles: Vec<_> = passwords
            .chunks(per)
            .map(|c| s.spawn(move || one(c)))
            .collect();
        for h in handles {
            match h.join() {
                Ok(r) => all.extend(r?),
                Err(_) => return Err("a breach lookup stopped unexpectedly".to_owned()),
            }
        }
        Ok(())
    })?;
    all.sort_unstable();
    Ok(all)
}

type Work = (Shared, Sender<Response>);

/// The worker: it decrypts the logins (briefly holding the daemon lock) and
/// then analyses them, one request at a time, always on this one thread.
fn worker() -> Option<&'static Mutex<Sender<Work>>> {
    static W: OnceLock<Option<Mutex<Sender<Work>>>> = OnceLock::new();
    W.get_or_init(|| {
        let (tx, rx): (Sender<Work>, Receiver<Work>) = channel();
        std::thread::Builder::new()
            .name("health".into())
            .spawn(move || {
                for (daemon, back) in rx {
                    let resp = run_now(&daemon);
                    trim_heap();
                    let _ = back.send(resp);
                }
            })
            .ok()
            .map(|_| Mutex::new(tx))
    })
    .as_ref()
}

/// Logins decrypted per hold of the daemon lock.
const CHUNK: usize = 200;

/// Decrypt the logins a few hundred at a time, letting other requests in
/// between (a status check waits for at most one chunk, not the whole vault),
/// then analyse them with the lock released.
fn run_now(daemon: &Shared) -> Response {
    let lock = || daemon.lock().unwrap_or_else(|p| p.into_inner());
    let gathered = (|| {
        let ids = lock().health_ids()?;
        let mut logins = Vec::new();
        for chunk in ids.chunks(CHUNK) {
            logins.extend(lock().health_logins(chunk)?);
            // Without a pause this thread would take the lock again before
            // a waiting request is woken.
            std::thread::sleep(std::time::Duration::from_micros(500));
        }
        Ok::<_, String>(HealthJob {
            logins,
            dir: lock().health_dir(),
        })
    })();
    match gathered {
        Ok(j) => Response::Health(j.run()),
        Err(m) => Response::Error(m),
    }
}

/// Give freed heap back to the system after a run, so the daemon does not
/// keep the working set of the biggest report it ever made.
fn trim_heap() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: malloc_trim only releases free memory; it takes no pointers.
    unsafe {
        nix::libc::malloc_trim(0);
    }
}

/// Run a health check on the health worker thread and wait for its answer.
/// The daemon lock is held only while the logins are decrypted. Everything the
/// check allocates is allocated on that one thread, so its memory is reused
/// from run to run instead of spreading over the allocator's arenas.
pub fn run_on_worker(daemon: &Shared) -> Response {
    let Some(w) = worker() else {
        return run_now(daemon);
    };
    let (back_tx, back_rx) = channel();
    let sent = w
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .send((daemon.clone(), back_tx));
    match sent {
        Ok(()) => back_rx
            .recv()
            .unwrap_or_else(|_| Response::Error("the health check failed".into())),
        Err(_) => run_now(daemon),
    }
}
