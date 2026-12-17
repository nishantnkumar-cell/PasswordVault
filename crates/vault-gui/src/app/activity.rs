//! The Activity page (docs/design/activity-log.md 2): the synced, signed
//! log of every device as one timeline, newest first, each device's chain
//! status (red when broken, a gap or unverified), filters, and the privacy
//! settings (detail and how long entries are kept).

use eframe::egui::{self, RichText, Ui};
use vault_ipc::{DeviceLog, Request, Response, Secret, UnlockMethod};

use super::{App, Op, page_header};
use crate::theme;

/// Rows drawn at most; the filters narrow the rest.
const MAX_ROWS: usize = 500;

#[derive(Default)]
pub struct ActivityPage {
    pub devices: Option<Vec<DeviceLog>>,
    /// `(full_detail, keep_days)` as vaultd has them, and as being edited.
    pub settings: Option<(bool, u16)>,
    pub edit: Option<(bool, u16)>,
    /// Device filter: `None` for every device.
    pub device: Option<u64>,
    /// Event filter: `None` for every kind.
    pub event: Option<String>,
    /// Text that must appear in the item title or client.
    pub text: String,
    /// Failed entries only.
    pub failed_only: bool,
    /// A change of the settings is on its way.
    pub saving: bool,
    /// Settings another device made that log less or keep less, waiting
    /// for this device's user to confirm them.
    pub pending: Option<(bool, u16)>,
    /// The master password, asked to log less or keep less.
    pub password: Secret,
}

impl ActivityPage {
    /// Forgets what was read (on lock).
    pub fn wipe(&mut self) {
        *self = ActivityPage::default();
    }
}

/// The colour of a device's status: green only for this device's own
/// intact log; amber for another device's intact chain (its key is trust
/// on first use); red for anything else, a missing log included.
fn tone(status: &str) -> egui::Color32 {
    if status.starts_with("intact") {
        theme::OK
    } else if status.starts_with("chain intact") {
        theme::WARN
    } else {
        theme::ERROR
    }
}

/// Whether going from `(full, keep)` to `new` logs less or keeps less.
fn reduces(old: (bool, u16), new: (bool, u16)) -> bool {
    (old.0 && !new.0) || new.1 < old.1
}

fn device_label(d: &DeviceLog) -> String {
    let name = d
        .name
        .clone()
        .unwrap_or_else(|| format!("device {:08x}", d.device_id & 0xffff_ffff));
    if d.own {
        format!("{name} (this device)")
    } else {
        name
    }
}

/// `YYYY-MM-DD HH:MM` (UTC).
fn when(t: u64) -> String {
    let s = t % 86_400;
    format!(
        "{} {:02}:{:02}",
        crate::kit::date(t),
        s / 3600,
        (s % 3600) / 60
    )
}

impl App {
    pub(super) fn activity_refresh(&mut self) {
        self.send(Op::ActivityAll, Request::ActivityAll);
        self.send(Op::ActivitySettings, Request::ActivitySettings);
    }

    pub(super) fn on_activity_result(&mut self, op: Op, r: Response) {
        match (op, r) {
            (Op::ActivityAll, Response::ActivityAll { devices, .. }) => {
                self.activity.devices = Some(devices);
            }
            (
                Op::ActivitySettings,
                Response::ActivitySettings {
                    full_detail,
                    keep_days,
                    pending,
                },
            ) => {
                self.activity.pending = pending;
                self.activity.password = Secret::default();
                if std::mem::take(&mut self.activity.saving) {
                    self.notice = Some("Activity log settings saved.".into());
                }
                self.activity.settings = Some((full_detail, keep_days));
                self.activity.edit = Some((full_detail, keep_days));
            }
            (_, Response::Error(m)) => self.error = Some(m),
            _ => self.error = Some("unexpected answer from vaultd".into()),
        }
    }

    pub(super) fn activity_page(&mut self, ui: &mut Ui) {
        page_header(
            ui,
            "Activity",
            "What every one of your devices did with the vault: unlocks and failed \
             attempts, items opened, fills and exports. Each device signs its own log, and \
             the entries are chained, so an edit, a gap or a missing tail shows. Someone \
             with your vault key can still delete a log, but not rewrite it unseen.",
        );
        let ok = self.busy.is_none();
        let mut save = None;
        let mut reload = false;
        theme::card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new("Devices")
                    .family(theme::semibold())
                    .color(theme::INK),
            );
            ui.add_space(6.0);
            match &self.activity.devices {
                None => {
                    ui.label(RichText::new("Loading…").color(theme::MUTED));
                }
                Some(list) if list.is_empty() => {
                    ui.label(RichText::new("Nothing logged yet.").color(theme::MUTED));
                }
                Some(list) => {
                    for d in list {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new(device_label(d)).color(theme::INK));
                            ui.label(RichText::new(&d.status).color(tone(&d.status)));
                        });
                    }
                }
            }
            ui.add_space(6.0);
            if ui.add_enabled(ok, egui::Button::new("Reload")).clicked() {
                reload = true;
            }
        });
        ui.add_space(12.0);
        if let Some((full, keep)) = self.activity.edit.as_mut() {
            theme::card().show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.label(
                    RichText::new("Privacy")
                        .family(theme::semibold())
                        .color(theme::INK),
                );
                ui.add_space(6.0);
                ui.radio_value(
                    full,
                    true,
                    "Full detail: items opened, fills and codes, with the item",
                );
                ui.radio_value(
                    full,
                    false,
                    "Unlocks only: no item events, and no entry names an item",
                );
                ui.horizontal(|ui| {
                    ui.label("Keep entries for");
                    for d in vault_core::actlog::KEEP_CHOICES {
                        ui.radio_value(keep, d, format!("{d} days"));
                    }
                });
                ui.label(
                    RichText::new(
                        "Synced to your other devices. Changing the detail does not rewrite \
                         older entries; a shorter time deletes older entries at the next unlock.",
                    )
                    .small()
                    .color(theme::MUTED),
                );
                if let Some((pd, pk)) = self.activity.pending {
                    ui.add_space(6.0);
                    ui.colored_label(
                        theme::WARN,
                        format!(
                            "Another device set {}, {pk} days. That logs less or keeps less, \
                             so it is not used here until you confirm it with your master \
                             password.",
                            if pd { "full detail" } else { "unlocks only" }
                        ),
                    );
                    if ui.add_enabled(ok, egui::Button::new("Use these")).clicked() {
                        *full = pd;
                        *keep = pk;
                    }
                }
                ui.add_space(6.0);
                let now = self.activity.settings.unwrap_or((*full, *keep));
                let less = reduces(now, (*full, *keep));
                if less {
                    ui.label("Logging less or keeping less needs your master password:");
                    ui.add(
                        egui::TextEdit::singleline(&mut *self.activity.password)
                            .password(true)
                            .desired_width(240.0),
                    );
                }
                let changed = Some((*full, *keep)) != self.activity.settings;
                let ready = !less || !self.activity.password.is_empty();
                if ui
                    .add_enabled(ok && changed && ready, egui::Button::new("Save"))
                    .clicked()
                {
                    save = Some((*full, *keep, less));
                }
            });
            ui.add_space(12.0);
        }
        if let Some((full_detail, keep_days, less)) = save {
            self.activity.saving = true;
            let proof = less.then(|| UnlockMethod::Password {
                password: std::mem::take(&mut self.activity.password),
            });
            self.act(
                "Saving…",
                Op::ActivitySettings,
                Request::SetActivitySettings {
                    full_detail,
                    keep_days,
                    proof,
                },
            );
        }
        if reload {
            self.activity_refresh();
        }
        self.activity_timeline(ui);
    }

    fn activity_timeline(&mut self, ui: &mut Ui) {
        // Taken out while drawing, so the filters can be edited.
        let Some(devices) = self.activity.devices.take() else {
            return;
        };
        let list = &devices;
        let page = &mut self.activity;
        let mut events: Vec<String> = list
            .iter()
            .flat_map(|d| d.entries.iter().map(|e| e.event.clone()))
            .collect();
        events.sort();
        events.dedup();
        theme::card().show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                let label = page
                    .device
                    .and_then(|id| list.iter().find(|d| d.device_id == id))
                    .map_or_else(|| "Every device".to_owned(), device_label);
                egui::ComboBox::from_id_salt("activity-device")
                    .selected_text(label)
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut page.device, None, "Every device");
                        for d in list {
                            ui.selectable_value(
                                &mut page.device,
                                Some(d.device_id),
                                device_label(d),
                            );
                        }
                    });
                egui::ComboBox::from_id_salt("activity-event")
                    .selected_text(page.event.clone().unwrap_or_else(|| "Every event".into()))
                    .show_ui(ui, |ui| {
                        ui.selectable_value(&mut page.event, None, "Every event");
                        for e in &events {
                            ui.selectable_value(&mut page.event, Some(e.clone()), e);
                        }
                    });
                ui.add(
                    egui::TextEdit::singleline(&mut page.text)
                        .hint_text("Item or program")
                        .desired_width(160.0),
                );
                ui.checkbox(&mut page.failed_only, "Failed only");
            });
            ui.add_space(8.0);
            let needle = page.text.to_lowercase();
            let mut rows: Vec<(&DeviceLog, &vault_ipc::LogLine)> = list
                .iter()
                .filter(|d| page.device.is_none_or(|id| id == d.device_id))
                .flat_map(|d| d.entries.iter().map(move |e| (d, e)))
                .filter(|(_, e)| page.event.as_ref().is_none_or(|w| *w == e.event))
                .filter(|(_, e)| !page.failed_only || !e.ok)
                .filter(|(_, e)| {
                    needle.is_empty()
                        || e.client.to_lowercase().contains(&needle)
                        || e.title
                            .as_ref()
                            .is_some_and(|t| t.to_lowercase().contains(&needle))
                })
                .collect();
            rows.sort_by_key(|(d, e)| std::cmp::Reverse((e.time, d.device_id, e.seq)));
            if rows.is_empty() {
                ui.label(RichText::new("No entries match.").color(theme::MUTED));
                return;
            }
            let more = rows.len().saturating_sub(MAX_ROWS);
            egui::Grid::new("activity-rows")
                .num_columns(5)
                .spacing([14.0, 6.0])
                .striped(true)
                .show(ui, |ui| {
                    for (d, e) in rows.into_iter().take(MAX_ROWS) {
                        ui.label(RichText::new(when(e.time)).color(theme::MUTED));
                        ui.label(device_label(d));
                        let ev = RichText::new(&e.event);
                        ui.label(if e.ok { ev } else { ev.color(theme::ERROR) });
                        let what = match (&e.title, e.item) {
                            (Some(t), _) => t.clone(),
                            (None, Some(_)) => "deleted item".into(),
                            (None, None) => String::new(),
                        };
                        ui.label(what);
                        let mut more = e.client.clone();
                        if !e.detail.is_empty() {
                            if !more.is_empty() {
                                more.push_str(" · ");
                            }
                            more.push_str(&e.detail);
                        }
                        if !e.ok {
                            more.push_str(" (failed)");
                        }
                        ui.label(RichText::new(more).color(theme::MUTED));
                        ui.end_row();
                    }
                });
            if more > 0 {
                ui.label(
                    RichText::new(format!("{more} older entries not shown; use the filters."))
                        .small()
                        .color(theme::MUTED),
                );
            }
        });
        self.activity.devices = Some(devices);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_this_devices_intact_log_is_green() {
        assert_eq!(tone("intact"), theme::OK);
        assert_eq!(tone("chain intact; signatures match ..."), theme::WARN);
        assert_eq!(tone("missing or never written: ..."), theme::ERROR);
        assert_eq!(tone("gap: entries 3-5 are missing"), theme::ERROR);
        assert!(reduces((true, 90), (false, 90)) && reduces((true, 90), (true, 30)));
        assert!(!reduces((false, 30), (true, 365)));
    }
}
