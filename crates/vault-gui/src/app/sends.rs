//! Secure send (docs/design/secure-send.md): the Send dialog of an item and
//! the Sent page. The steps are vault_cloud::flows, run on a thread of their
//! own; this file only draws and collects the form.

use std::io::Read;
use std::sync::{Arc, Mutex};

use eframe::egui::text_edit::TextEditState;
use eframe::egui::{self, Margin, RichText, Stroke, TextEdit, Ui};
use vault_cloud::flows::{self, MadeSend, NewSend, Sent, SentList};
use vault_core::item::{FieldKind, ItemData, ItemKind};
use vault_core::send::{Content, Kind, MAX_BODY, Passphrase};
use vault_ipc::{ItemId, Response, Secret, SentField};
use zeroize::Zeroizing;

use super::{App, Op, keys, page_header, pick_file, unix_now};
use crate::client::{CloudJob, Work};
use crate::theme::{self, Icon};

/// What the worker hands back.
#[derive(Default)]
pub struct Out {
    made: Option<MadeSend>,
    list: Option<SentList>,
}

#[derive(Default)]
pub struct SendsPage {
    out: Arc<Mutex<Out>>,
    form: Option<SendForm>,
    list: Option<SentList>,
    /// The send being asked about before it is deleted.
    confirm: Option<String>,
    /// What a job still running is doing. Apart from `App::busy`, which other
    /// answers clear.
    waiting: Option<&'static str>,
    /// Goes up on every lock.
    epoch: u32,
    /// The text boxes' undo history is to be dropped.
    forget: bool,
}

impl SendsPage {
    /// Forgets the typed secrets, the link and the list (on lock). A late
    /// answer from a job goes to the old, dropped, `out` and is ignored.
    pub fn wipe(&mut self) {
        *self = SendsPage {
            epoch: self.epoch.wrapping_add(1),
            forget: true,
            ..SendsPage::default()
        };
    }

    /// An answer to a job of `epoch` came. False when it is from before a
    /// lock.
    pub(super) fn answered(&mut self, epoch: u32) -> bool {
        let current = epoch == self.epoch;
        if current {
            self.waiting = None;
        }
        current
    }
}

/// The dialog's text boxes: text, file path, own passphrase, note.
const INPUTS: [&str; 4] = ["send-text", "send-path", "send-own", "send-note"];

fn input_id(name: &str) -> egui::Id {
    egui::Id::unique(name)
}

/// egui keeps each text box's undo history by its id, so Ctrl+Z would bring
/// back what was typed into an earlier dialog.
fn forget_inputs(ctx: &egui::Context) {
    ctx.data_mut(|d| {
        for name in INPUTS {
            d.remove::<TextEditState>(input_id(name));
        }
    });
}

/// What the dialog sends.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    /// One of [`item_fields`].
    Field(usize),
    Whole,
    Text,
    File,
}

struct SendForm {
    item: ItemId,
    source: Source,
    text: Secret,
    path: String,
    views: u32,
    hours: u64,
    passphrase: bool,
    own: Secret,
    note: String,
    /// The link, shown until the dialog closes and kept nowhere else.
    made: Option<MadeSend>,
}

/// One thing of an item that can be sent.
struct Part {
    /// The name the vault notes, as `vault send --field` takes it.
    name: String,
    label: String,
    value: Zeroizing<String>,
    /// Hidden on the item's page until shown.
    secret: bool,
}

/// The item's non-empty fields. The one-time code's setup key and private
/// keys are not among them.
fn item_fields(item: &ItemData) -> Vec<Part> {
    let mut out = Vec::new();
    let mut add = |name: &str, label: &str, value: &str, secret: bool| {
        if !value.is_empty() {
            out.push(Part {
                name: name.to_owned(),
                label: label.to_owned(),
                value: Zeroizing::new(value.to_owned()),
                secret,
            });
        }
    };
    add("password", "Password", &item.password, true);
    add("username", "Username", &item.username, false);
    for u in &item.urls {
        add("website", "Website", &u.url, false);
    }
    if let Some(c) = &item.card {
        add("Name on card", "Name on card", &c.holder, false);
        add("Number", "Number", &c.number, true);
        add("Expires", "Expires", &c.expiry(), false);
        add("Security code", "Security code", &c.cvv, true);
        add("PIN", "PIN", &c.pin, true);
    }
    if let Some(i) = &item.identity {
        for (label, value) in [
            ("Name", i.full_name().as_str()),
            ("Company", &i.company),
            ("Email", &i.email),
            ("Phone", &i.phone),
            ("Address line 1", &i.address1),
            ("Address line 2", &i.address2),
            ("Address line 3", &i.address3),
            ("City", &i.city),
            ("Region", &i.region),
            ("Postcode", &i.postcode),
            ("Country", &i.country),
        ] {
            add(label, label, value, false);
        }
    }
    for f in &item.fields {
        add(&f.name, &f.name, &f.value, f.kind == FieldKind::Hidden);
    }
    // A secure note's text is its secret.
    add("notes", "Notes", &item.notes, item.kind == ItemKind::Note);
    out
}

/// The whole item as text: its title, then a line for each field.
fn whole_text(item: &ItemData) -> Zeroizing<String> {
    let parts = item_fields(item);
    let room = item.title.len()
        + parts
            .iter()
            .map(|p| p.label.len() + p.value.len() + 3)
            .sum::<usize>()
        + 1;
    // Sized up front, so no copy of the secrets is left in outgrown buffers.
    let mut out = Zeroizing::new(String::with_capacity(room));
    out.push_str(&item.title);
    out.push('\n');
    for p in parts {
        out.push_str(&p.label);
        out.push_str(": ");
        out.push_str(&p.value);
        out.push('\n');
    }
    out
}

/// A passphrase is on by default when anything hidden goes (design section
/// 1): a password, card number or code, PIN, hidden field or secure note.
fn holds_secret(item: &ItemData, source: Source) -> bool {
    match source {
        Source::Field(n) => item_fields(item).get(n).is_some_and(|p| p.secret),
        Source::Whole => item_fields(item).iter().any(|p| p.secret),
        Source::Text | Source::File => false,
    }
}

/// The file's name and bytes, at most 1 MiB.
fn read_file(path: &str) -> vault_cloud::Result<(String, Zeroizing<Vec<u8>>)> {
    let path = keys::expand(path);
    let fail = |e: std::io::Error| vault_cloud::Error(format!("{path}: {e}"));
    let f = std::fs::File::open(&path).map_err(fail)?;
    // Room for all of it, so reading leaves no copies behind.
    let mut v = Zeroizing::new(Vec::with_capacity(MAX_BODY + 1));
    f.take(MAX_BODY as u64 + 1)
        .read_to_end(&mut v)
        .map_err(fail)?;
    if v.len() > MAX_BODY {
        return Err(vault_cloud::Error("a send holds at most 1 MiB".into()));
    }
    let name = std::path::Path::new(&path)
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file")
        .to_owned();
    Ok((name, v))
}

/// "in 3 days", "in 5 hours", "in 12 minutes".
fn from_now(secs: u64) -> String {
    let (n, unit) = match secs {
        0..3600 => (secs / 60, "minute"),
        3600..172_800 => (secs / 3600, "hour"),
        _ => (secs / 86_400, "day"),
    };
    if n == 1 {
        format!("in 1 {unit}")
    } else {
        format!("in {n} {unit}s")
    }
}

fn muted(ui: &mut Ui, text: &str) {
    ui.add(egui::Label::new(RichText::new(text).small().color(theme::MUTED)).wrap());
}

/// What a click in the dialog asks for.
enum Ask {
    Nothing,
    Close,
    Create,
    Copy(Secret, &'static str),
}

impl App {
    /// The Send… button: a dialog for the open item.
    pub(super) fn start_send(&mut self) {
        let Some((id, item)) = &self.open else {
            return;
        };
        let source = if item_fields(item).is_empty() {
            Source::Text
        } else {
            Source::Field(0)
        };
        self.sends.form = Some(SendForm {
            item: *id,
            source,
            text: Secret::default(),
            path: String::new(),
            views: 1,
            hours: 24,
            passphrase: holds_secret(item, source),
            own: Secret::default(),
            note: String::new(),
            made: None,
        });
        self.error = None;
        self.notice = None;
    }

    /// Asks for the sends again (when the Sent page opens and on Refresh).
    pub(super) fn sends_refresh(&mut self) {
        self.sends_job("Reading the list…", Op::SentList(self.sends.epoch), {
            let out = self.sends.out.clone();
            Box::new(move |call| {
                let list = flows::sent(call)?;
                if let Ok(mut o) = out.lock() {
                    o.list = Some(list);
                }
                Ok(Response::Ok)
            })
        });
    }

    fn sends_job(&mut self, busy: &'static str, op: Op, job: CloudJob) {
        self.sends.waiting = Some(busy);
        self.act_work(busy, op, Work::Detached(job));
    }

    pub(super) fn on_sends_result(&mut self, op: Op) {
        let (made, list) = match self.sends.out.lock() {
            Ok(mut o) => (o.made.take(), o.list.take()),
            Err(_) => return,
        };
        if list.is_some() {
            self.sends.list = list;
        }
        match op {
            Op::SendCreate(_) => {
                if let (Some(f), Some(m)) = (self.sends.form.as_mut(), made) {
                    f.made = Some(m);
                    f.text = Secret::default();
                    f.own = Secret::default();
                    self.sends.forget = true;
                }
            }
            Op::SentDelete(_) => {
                self.notice = Some("Deleted. The link no longer works.".into());
                // Keep the notice over the refresh.
                let notice = self.notice.clone();
                self.sends_refresh();
                self.notice = notice;
            }
            _ => {}
        }
    }

    fn create_send(&mut self) {
        let Some(f) = &self.sends.form else {
            return;
        };
        let Some((_, item)) = self.open.as_ref().filter(|(id, _)| *id == f.item) else {
            self.error = Some("The item is no longer open. Close this and try again.".into());
            return;
        };
        // Text to seal, or the path of the file to read on the worker.
        let (body, what): (Result<Zeroizing<Vec<u8>>, String>, Option<SentField>) = match f.source {
            Source::Field(n) => {
                let Some(p) = item_fields(item).into_iter().nth(n) else {
                    return;
                };
                let what = SentField {
                    item: f.item,
                    field: p.name,
                };
                (Ok(Zeroizing::new(p.value.as_bytes().to_vec())), Some(what))
            }
            Source::Whole => (
                Ok(Zeroizing::new(whole_text(item).as_bytes().to_vec())),
                Some(SentField {
                    item: f.item,
                    field: String::new(),
                }),
            ),
            Source::Text => (Ok(Zeroizing::new(f.text.as_bytes().to_vec())), None),
            Source::File => (Err(f.path.clone()), None),
        };
        let passphrase = if !f.passphrase {
            Passphrase::None
        } else if f.own.is_empty() {
            Passphrase::Generate
        } else {
            Passphrase::Given(Zeroizing::new(f.own.to_string()))
        };
        let (views, seconds, note) = (f.views, f.hours * 3600, f.note.trim().to_owned());
        let out = self.sends.out.clone();
        self.sends_job(
            "Making the link…",
            Op::SendCreate(self.sends.epoch),
            Box::new(move |call| {
                let (kind, name, mime, body) = match body {
                    Ok(text) => {
                        if text.len() > MAX_BODY {
                            return Err(vault_cloud::Error("a send holds at most 1 MiB".into()));
                        }
                        (Kind::Text, String::new(), "text/plain", text)
                    }
                    Err(path) => {
                        let (name, bytes) = read_file(&path)?;
                        (Kind::File, name, "application/octet-stream", bytes)
                    }
                };
                let made = flows::send_new(
                    call,
                    NewSend {
                        content: Content {
                            kind,
                            name: &name,
                            mime,
                            body: &body,
                        },
                        passphrase,
                        views,
                        seconds,
                        note,
                        what,
                    },
                )?;
                if let Ok(mut o) = out.lock() {
                    o.made = Some(made);
                }
                Ok(Response::Ok)
            }),
        );
    }

    /// Drops the dialog's undo history after it closed or the vault locked.
    pub(super) fn forget_send_inputs(&mut self, ctx: &egui::Context) {
        if std::mem::take(&mut self.sends.forget) {
            forget_inputs(ctx);
        }
    }

    /// The Send dialog, over the window.
    pub(super) fn send_dialog(&mut self, ui: &mut Ui) {
        let ctx = ui.ctx().clone();
        let busy = self.sends.waiting;
        let error = self.error.clone();
        let notice = self.notice.clone();
        let item = self.open.as_ref().map(|(id, i)| (*id, i));
        let Some(f) = self.sends.form.as_mut() else {
            return;
        };
        let item = item.filter(|(id, _)| *id == f.item).map(|(_, i)| i);
        let mut ask = Ask::Nothing;
        let width = (ctx.content_rect().width() - 48.0).clamp(220.0, 460.0);
        let height = (ctx.content_rect().height() - 96.0).max(200.0);
        let modal = egui::Modal::new(egui::Id::unique("send"))
            .backdrop_color(egui::Color32::from_rgba_unmultiplied(21, 23, 28, 90))
            .frame(
                theme::card()
                    .inner_margin(Margin::same(20))
                    .corner_radius(14)
                    .stroke(Stroke::new(1.0, theme::BORDER_STRONG)),
            )
            .show(&ctx, |ui| {
                ui.set_width(width);
                egui::ScrollArea::vertical()
                    .max_height(height)
                    .show(ui, |ui| {
                        if let Some(made) = &f.made {
                            made_view(ui, made, &mut ask);
                            if let Some(n) = &notice {
                                muted(ui, n);
                            }
                        } else if let Some(item) = item {
                            form_view(ui, f, item, busy, &mut ask);
                        } else {
                            ui.spinner();
                        }
                        if let Some(e) = &error {
                            ui.add_space(6.0);
                            ui.colored_label(theme::ERROR, e);
                        }
                    });
            });
        // Escape or a click outside closes the form, but not the only copy
        // of a link, nor a send that is being made.
        if modal.should_close() && f.made.is_none() && busy.is_none() {
            ask = Ask::Close;
        }
        match ask {
            Ask::Nothing => {}
            Ask::Close => {
                self.sends.form = None;
                self.sends.forget = true;
                self.error = None;
            }
            Ask::Create => self.create_send(),
            Ask::Copy(text, what) => self.copy(&text, what),
        }
        self.forget_send_inputs(&ctx);
    }

    /// The Sent page: every live send, with Delete now.
    pub(super) fn sent_page(&mut self, ui: &mut Ui) {
        page_header(
            ui,
            "Sent",
            "One-time links you made with Send… on an item. Deleting one stops its link at once.",
        );
        let ok = self.busy.is_none() && self.sends.waiting.is_none();
        let mut refresh = false;
        let mut delete = None;
        ui.add_enabled_ui(ok, |ui| {
            refresh = theme::button(ui, Icon::Sync, "Refresh").clicked();
        });
        ui.add_space(8.0);
        if let Some(list) = &self.sends.list {
            if let Some(e) = &list.error {
                ui.colored_label(
                    theme::WARN,
                    format!("The server could not be asked, so this is what the vault noted. {e}"),
                );
                ui.add_space(8.0);
            }
            if list.entries.is_empty() {
                ui.label(RichText::new("No live sends.").color(theme::MUTED));
            } else {
                let now = unix_now();
                theme::card().show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    for (n, s) in list.entries.iter().enumerate() {
                        if n > 0 {
                            ui.separator();
                        }
                        if self.sent_row(ui, s, now, ok) {
                            delete = Some(s.id.clone());
                        }
                    }
                });
            }
        } else if !ok {
            ui.spinner();
        }
        if refresh {
            self.sends_refresh();
        }
        if delete.is_some() {
            self.sends.confirm = delete;
        }
        if let Some(id) = self.sends.confirm.clone() {
            match theme::confirm(
                ui.ctx(),
                "confirm-send-delete",
                "Delete this send?",
                "Its link stops working at once. This cannot be undone.",
                "Yes, delete",
            ) {
                theme::Confirm::Yes => {
                    self.sends.confirm = None;
                    self.sends_job(
                        "Deleting…",
                        Op::SentDelete(self.sends.epoch),
                        Box::new(move |call| {
                            flows::send_delete(call, &id)?;
                            Ok(Response::Ok)
                        }),
                    );
                }
                theme::Confirm::No => self.sends.confirm = None,
                theme::Confirm::Open => {}
            }
        }
    }

    /// One send. True when Delete now was clicked.
    fn sent_row(&self, ui: &mut Ui, s: &Sent, now: u64, ok: bool) -> bool {
        let what = match s.record.as_ref().map(|r| &r.what) {
            None => "Not noted in this vault".to_owned(),
            Some(None) => "Typed text or a file".to_owned(),
            Some(Some(w)) => {
                let title = self
                    .items
                    .iter()
                    .find(|i| i.id == w.item)
                    .map_or("A deleted item", |i| i.title.as_str());
                if w.field.is_empty() {
                    format!("{title}: whole item")
                } else {
                    format!("{title}: {}", w.field)
                }
            }
        };
        ui.add(
            egui::Label::new(
                RichText::new(what)
                    .family(theme::semibold())
                    .color(theme::INK),
            )
            .wrap(),
        );
        if let Some(r) = s.record.as_ref().filter(|r| !r.note.is_empty()) {
            ui.add(egui::Label::new(&r.note).wrap());
        }
        let views = match &s.server {
            Some(i) if i.opened => "Opened".to_owned(),
            Some(i) if i.views_left == 1 => "1 view left".to_owned(),
            Some(i) => format!("{} views left", i.views_left),
            None => "Views left unknown".to_owned(),
        };
        let expires = s
            .server
            .as_ref()
            .map(|i| i.expires)
            .or(s.record.as_ref().map(|r| r.expires))
            .unwrap_or(now);
        muted(
            ui,
            &format!("{views}, expires {}", from_now(expires.saturating_sub(now))),
        );
        if let Some(fails) = s.server.as_ref().map(|i| i.fails).filter(|f| *f > 0) {
            ui.colored_label(
                theme::WARN,
                format!("{fails} wrong passphrase tries: consider deleting it."),
            );
        }
        ui.add_enabled_ui(ok, |ui| {
            theme::danger(ui, Icon::Trash, "Delete now").clicked()
        })
        .inner
    }
}

/// The link and passphrase, once.
fn made_view(ui: &mut Ui, made: &MadeSend, ask: &mut Ask) {
    ui.label(theme::title("Link made", 17.0));
    ui.add_space(6.0);
    muted(
        ui,
        "It is shown only now; the vault does not keep it. Copy it before closing.",
    );
    ui.add_space(8.0);
    ui.add(egui::Label::new(RichText::new(made.link.as_str()).monospace()).wrap());
    if theme::primary_small(ui, Icon::Copy, "Copy link").clicked() {
        *ask = Ask::Copy(made.link.clone(), "Link");
    }
    ui.add_space(10.0);
    if let Some(p) = &made.passphrase {
        ui.label("Passphrase (give it another way, for example by phone):");
        ui.add(egui::Label::new(RichText::new(p.as_str()).monospace().size(15.0)).wrap());
        if theme::soft_icon(ui, Icon::Copy, "Copy passphrase").clicked() {
            *ask = Ask::Copy(p.clone(), "Passphrase");
        }
    } else {
        ui.label("No passphrase: anyone with the whole link can open it.");
    }
    if let Some(w) = &made.warning {
        ui.colored_label(theme::WARN, w);
    }
    ui.add_space(12.0);
    if ui.button("Done").clicked() {
        *ask = Ask::Close;
    }
}

/// The choices of design section 1.
fn form_view(
    ui: &mut Ui,
    f: &mut SendForm,
    item: &ItemData,
    busy: Option<&'static str>,
    ask: &mut Ask,
) {
    ui.add(egui::Label::new(theme::title(format!("Send from {}", item.title), 17.0)).wrap());
    ui.add_space(6.0);
    muted(
        ui,
        "A link for someone without Secret Vault, stored encrypted on your sync server.",
    );
    ui.add_space(8.0);
    let fields = item_fields(item);
    let before = f.source;
    let name = |s: Source| match s {
        Source::Field(n) => fields.get(n).map_or("", |p| p.label.as_str()).to_owned(),
        Source::Whole => "The whole item as text".to_owned(),
        Source::Text => "Text I type".to_owned(),
        Source::File => "A file".to_owned(),
    };
    ui.horizontal(|ui| {
        let l = ui.label("What");
        egui::ComboBox::from_id_salt("send-what")
            .selected_text(name(f.source))
            .show_ui(ui, |ui| {
                let all = (0..fields.len()).map(Source::Field).chain([
                    Source::Whole,
                    Source::Text,
                    Source::File,
                ]);
                for s in all {
                    ui.selectable_value(&mut f.source, s, name(s));
                }
            })
            .response
            .labelled_by(l.id);
    });
    if f.source != before {
        f.passphrase = holds_secret(item, f.source);
    }
    match f.source {
        Source::Whole => muted(
            ui,
            "Every field shown, including the password and notes. The one-time code's setup \
             key and private keys are left out.",
        ),
        Source::Text => {
            let l = ui.label("Text to send");
            ui.add(
                TextEdit::multiline(&mut *f.text)
                    .id(input_id(INPUTS[0]))
                    .desired_rows(4)
                    .desired_width(f32::INFINITY),
            )
            .labelled_by(l.id);
        }
        Source::File => {
            ui.horizontal(|ui| {
                let l = ui.label("File (up to 1 MiB)");
                ui.add(
                    TextEdit::singleline(&mut f.path)
                        .id(input_id(INPUTS[1]))
                        .desired_width(220.0),
                )
                .labelled_by(l.id);
                if theme::soft_icon(ui, Icon::Folder, "Browse…").clicked()
                    && let Some(p) = pick_file(ui.ctx(), "File to send", &[], &f.path)
                {
                    f.path = p;
                }
            });
        }
        Source::Field(_) => {}
    }
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        let l = ui.label("Views");
        ui.add(egui::DragValue::new(&mut f.views).range(1..=10))
            .labelled_by(l.id);
        ui.add_space(12.0);
        let l = ui.label("Expires after");
        ui.add(
            egui::DragValue::new(&mut f.hours)
                .range(1..=168)
                .suffix(" h"),
        )
        .labelled_by(l.id);
    });
    ui.checkbox(&mut f.passphrase, "Ask for a passphrase (recommended)");
    if f.passphrase {
        let l = ui.label("Your own passphrase (empty: four words are made)");
        ui.add(
            TextEdit::singleline(&mut *f.own)
                .id(input_id(INPUTS[2]))
                .password(true)
                .desired_width(f32::INFINITY),
        )
        .labelled_by(l.id);
    }
    let l = ui.label("Note for yourself, such as who it is for");
    ui.add(
        TextEdit::singleline(&mut f.note)
            .id(input_id(INPUTS[3]))
            .char_limit(64)
            .desired_width(f32::INFINITY),
    )
    .labelled_by(l.id);
    ui.add_space(12.0);
    let ready = busy.is_none()
        && match f.source {
            Source::Text => !f.text.is_empty(),
            Source::File => !f.path.trim().is_empty(),
            Source::Field(_) | Source::Whole => true,
        };
    ui.horizontal(|ui| {
        if theme::primary(ui, ready, "Create link").clicked() {
            *ask = Ask::Create;
        }
        if ui
            .add_enabled(busy.is_none(), egui::Button::new("Cancel"))
            .clicked()
        {
            *ask = Ask::Close;
        }
        if let Some(b) = busy {
            ui.spinner();
            ui.label(b);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whole_item_text_and_passphrase_default() {
        let mut item = ItemData::default();
        item.title = "Mail".into();
        item.username = "sam".into();
        item.password = "example-pw".into();
        assert_eq!(
            whole_text(&item).as_str(),
            "Mail\nPassword: example-pw\nUsername: sam\n"
        );
        assert!(holds_secret(&item, Source::Field(0)));
        assert!(holds_secret(&item, Source::Whole));
        assert!(!holds_secret(&item, Source::Field(1)));
        assert!(!holds_secret(&item, Source::Text));
    }

    #[test]
    fn hidden_fields_default_to_a_passphrase() {
        let mut item = ItemData::default();
        item.username = "sam".into();
        assert!(!holds_secret(&item, Source::Whole));
        item.fields.push(vault_core::item::CustomField {
            name: "Door".into(),
            value: "x".repeat(4),
            kind: FieldKind::Hidden,
        });
        assert!(holds_secret(&item, Source::Field(1)));
        assert!(holds_secret(&item, Source::Whole));
    }

    #[test]
    fn forgetting_the_inputs_drops_their_undo_history() {
        use eframe::egui::accesskit::Role;
        use eframe::egui::{Key, Modifiers};
        use egui_kittest::Harness;
        use egui_kittest::kittest::Queryable;

        let form = SendForm {
            item: Default::default(),
            source: Source::Text,
            text: Secret::default(),
            path: String::new(),
            views: 1,
            hours: 24,
            passphrase: false,
            own: Secret::default(),
            note: String::new(),
            made: None,
        };
        let item = ItemData::default();
        let mut styled = false;
        let mut h = Harness::new_ui_state(
            move |ui, f: &mut SendForm| {
                // The theme's fonts are there from the frame after.
                if std::mem::replace(&mut styled, true) {
                    form_view(ui, f, &item, None, &mut Ask::Nothing);
                } else {
                    theme::apply(ui.ctx());
                }
            },
            form,
        );
        h.run_steps(2);
        let undo = |h: &mut Harness<'_, SendForm>| {
            h.get_by_role(Role::MultilineTextInput).focus();
            h.run_steps(2);
            h.key_press_modifiers(Modifiers::COMMAND, Key::Z);
            h.run_steps(2);
        };
        h.get_by_role(Role::MultilineTextInput).focus();
        h.run_steps(2);
        h.get_by_role(Role::MultilineTextInput).type_text("abc");
        // Long enough for an undo point.
        h.run_steps(20);
        h.state_mut().text = Secret::default();
        h.run_steps(2);
        undo(&mut h);
        assert_eq!(h.state().text.as_str(), "abc", "undo should work here");

        h.state_mut().text = Secret::default();
        h.run_steps(2);
        forget_inputs(&h.ctx);
        undo(&mut h);
        assert_eq!(h.state().text.as_str(), "");
    }

    #[test]
    fn expiry_in_words() {
        assert_eq!(from_now(120), "in 2 minutes");
        assert_eq!(from_now(3600), "in 1 hour");
        assert_eq!(from_now(3 * 86_400), "in 3 days");
    }
}
