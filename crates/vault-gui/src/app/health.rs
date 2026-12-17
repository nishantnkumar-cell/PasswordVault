//! The Health page (docs/design/vault-health.md 2): what `vaultd` found, as
//! titles only, with a change-password link and a Dismiss for each finding.

use std::process::Command;

use eframe::egui::{self, RichText, Ui};
use vault_core::health::Reason;
use vault_ipc::{BreachState, HealthItem, HealthReport, ItemId, Request};

use super::{App, Op, View, page_header};
use crate::theme;

/// What a click on the page asks for.
enum Do {
    Show(ItemId),
    Open(String),
    Dismiss(ItemId, Reason),
    Refresh,
}

impl App {
    /// Ask `vaultd` to check the logins.
    pub(super) fn check_health(&mut self) {
        self.act("Checking your logins…", Op::Health, Request::Health);
    }

    pub(super) fn health_page(&mut self, ui: &mut Ui) {
        page_header(
            ui,
            "Password health",
            "Checked on this computer by vaultd. Nothing about your passwords is sent anywhere.",
        );
        let Some(r) = &self.health else {
            return;
        };
        let mut wanted = None;
        ui.horizontal(|ui| {
            ui.label(format!("Checked {} logins.", r.checked));
            if ui.button("Check again").clicked() {
                wanted = Some(Do::Refresh);
            }
        });
        ui.add_space(10.0);
        let own_url = |id: ItemId| {
            self.items
                .iter()
                .find(|i| i.id == id)
                .and_then(|i| i.urls.iter().find(|u| is_web(u)))
                .cloned()
        };
        breach_card(ui, r, &own_url, &mut wanted);
        if !r.reused.is_empty() {
            theme::card().show(ui, |ui| {
                ui.label(theme::title(format!("Reused ({})", r.reused.len()), 16.0));
                for (n, group) in r.reused.iter().enumerate() {
                    ui.label(
                        RichText::new(format!("Password {} is on {} logins", n + 1, group.len()))
                            .color(theme::MUTED),
                    );
                    rows(ui, group, Reason::Reused, &own_url, &mut wanted);
                }
            });
            ui.add_space(8.0);
        }
        for (name, list, reason) in [
            ("Weak", &r.weak, Reason::Weak),
            ("Old", &r.old, Reason::Old),
            ("Two-step available", &r.twofa, Reason::TwoStep),
        ] {
            group(ui, name, list, reason, &own_url, &mut wanted);
        }
        if r.reused.is_empty() && r.weak.is_empty() && r.old.is_empty() && r.twofa.is_empty() {
            ui.label("No reused, weak or old passwords, and no two-step sign-in to add.");
        }
        match wanted {
            Some(Do::Refresh) => self.check_health(),
            Some(Do::Show(id)) => {
                self.show_category(super::Filter::All);
                self.go(View::Items);
                self.select(id);
            }
            Some(Do::Open(url)) => {
                if let Err(m) = open_web(&url) {
                    self.error = Some(m);
                }
            }
            Some(Do::Dismiss(id, reason)) => {
                self.act(
                    "Dismissing…",
                    Op::HealthDismiss(id, reason),
                    Request::GetItem { id },
                );
            }
            None => {}
        }
    }
}

/// The likely-breached group, or why there is none.
fn breach_card(
    ui: &mut Ui,
    r: &HealthReport,
    own_url: &dyn Fn(ItemId) -> Option<String>,
    wanted: &mut Option<Do>,
) {
    theme::card().show(ui, |ui| {
        ui.label(theme::title(
            format!("Likely breached ({})", r.breached.len()),
            16.0,
        ));
        match &r.breach {
            BreachState::NotInstalled => {
                ui.label(
                    "Download the breach list to check: get it from a release, then run \
                     `vault health install FOLDER`.",
                );
            }
            BreachState::Unusable(why) => {
                ui.colored_label(
                    theme::WARN,
                    format!("The breach list cannot be used: {why}"),
                );
            }
            BreachState::Installed { date, size, .. } => {
                ui.label(
                    RichText::new(format!(
                        "Breach list of {}, {} MB, from Have I Been Pwned (CC BY 4.0).",
                        day(*date),
                        size / 1_000_000
                    ))
                    .color(theme::MUTED),
                );
                if now().saturating_sub(*date) > vault_core::breach::STALE_AFTER {
                    ui.colored_label(theme::WARN, "It is over a year old: install a newer one.");
                }
                ui.label(
                    "About 1 in 256 passwords that were never leaked is also flagged here. \
                     Changing a flagged password is still safe.",
                );
                rows(ui, &r.breached, Reason::Breached, own_url, wanted);
            }
        }
    });
    ui.add_space(8.0);
}

fn group(
    ui: &mut Ui,
    name: &str,
    list: &[HealthItem],
    reason: Reason,
    own_url: &dyn Fn(ItemId) -> Option<String>,
    wanted: &mut Option<Do>,
) {
    if list.is_empty() {
        return;
    }
    theme::card().show(ui, |ui| {
        ui.label(theme::title(format!("{name} ({})", list.len()), 16.0));
        rows(ui, list, reason, own_url, wanted);
    });
    ui.add_space(8.0);
}

fn rows(
    ui: &mut Ui,
    list: &[HealthItem],
    reason: Reason,
    own_url: &dyn Fn(ItemId) -> Option<String>,
    wanted: &mut Option<Do>,
) {
    for i in list {
        ui.horizontal_wrapped(|ui| {
            if ui.add(egui::Link::new(&i.title)).clicked() {
                *wanted = Some(Do::Show(i.id));
            }
            if let Some(url) = &i.change_url {
                if ui.button("Change password").on_hover_text(url).clicked() {
                    *wanted = Some(Do::Open(url.clone()));
                }
                if let Some(site) = own_url(i.id)
                    && ui.button("Open site").on_hover_text(&site).clicked()
                {
                    *wanted = Some(Do::Open(site));
                }
            }
            if ui.button("Dismiss").clicked() {
                *wanted = Some(Do::Dismiss(i.id, reason));
            }
        });
    }
}

fn is_web(url: &str) -> bool {
    url.starts_with("https://") || url.starts_with("http://")
}

/// Open a web address in the default browser. No shell is involved, so an
/// address from an item cannot run anything.
fn open_web(url: &str) -> Result<(), String> {
    if !is_web(url) {
        return Err("that is not a web address".into());
    }
    #[cfg(target_os = "linux")]
    let mut c = Command::new("xdg-open");
    #[cfg(target_os = "macos")]
    let mut c = Command::new("open");
    #[cfg(windows)]
    let mut c = {
        let mut c = Command::new("rundll32");
        c.arg("url.dll,FileProtocolHandler");
        c
    };
    c.arg(url)
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("could not open the browser: {e}"))
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// A Unix time as `YYYY-MM-DD` (UTC).
fn day(t: u64) -> String {
    let z = (t / 86_400) as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!("{y:04}-{m:02}-{d:02}")
}
