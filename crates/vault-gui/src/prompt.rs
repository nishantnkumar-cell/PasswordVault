//! The approval window `vaultd` opens: a program asking to pair, to fill a
//! card into a web page, to use a key held in the vault (an SSH login, a
//! git signature), or an application asking to use the Secret Service. Who is asking, what they would get, Deny or Allow. Deny
//! has the focus, Escape denies, Allow stays grey until the window has had
//! the focus for [`ALLOW_DELAY`], and the window denies by itself after a
//! minute.

use std::time::{Duration, Instant};

use eframe::egui::{self, Key, Margin, RichText, Ui};
use zeroize::Zeroizing;

use crate::theme;

/// How long the window waits before denying.
pub const TIMEOUT: Duration = Duration::from_secs(60);

/// How long the window must have had the focus before Allow works. A click
/// (or a script's synthetic click) on a window that just appeared, or that
/// just came to the front under the pointer, cannot approve by accident.
pub const ALLOW_DELAY: Duration = Duration::from_millis(1200);

/// What the daemon passed on the command line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// The client's name; empty for a key use, which names no client.
    pub client: String,
    pub ask: Ask,
    pub program: Option<String>,
}

/// What is being approved.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ask {
    /// Pair the client, for autofill only or for everything.
    Pair { autofill: bool },
    /// Fill the described card into a page on `origin`.
    FillCard { card: String, origin: String },
    /// Fill a login saved for another website into a page on `origin`
    /// (`update` false), or change a login's password to one a page on
    /// `origin` sent (`update` true). `item` describes the login. With
    /// `like`, the page looks like that saved site: the login is saved there
    /// (new, or `update`) only if the user is sure.
    Login {
        update: bool,
        item: String,
        origin: String,
        like: Option<String>,
    },
    /// Use the key titled `key`, for `purpose`.
    Use { key: String, purpose: String },
    /// Let the program read and store app passwords through the Secret
    /// Service; `command` is its command line, if known.
    App { command: Option<String> },
    /// Make or use a passkey for `website`, asked for by the page `origin`.
    Passkey {
        kind: PasskeyKind,
        website: String,
        origin: String,
        accounts: Vec<String>,
        verify: Verify,
    },
}

/// What a passkey request is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PasskeyKind {
    Create,
    /// One is saved already; there is nothing to create.
    Saved,
    SignIn,
    /// The vault is locked: unlock it to go on with the request.
    Unlock,
}

/// Whether the passkey window asks for the master password.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verify {
    Hidden,
    Optional,
    Required,
}

/// Parse `--passkey create|saved|sign-in|unlock --website NAME --origin ORIGIN
/// --verify hidden|optional|required --account NAME... [--program PATH]`.
fn passkey_args(args: &[String]) -> Result<Request, String> {
    let mut kind = None;
    let mut website = None;
    let mut origin = None;
    let mut verify = None;
    let mut program = None;
    let mut accounts = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut val = || it.next().cloned().ok_or(format!("{a} needs a value"));
        match a.as_str() {
            "--passkey" => {
                kind = Some(match val()?.as_str() {
                    "create" => PasskeyKind::Create,
                    "saved" => PasskeyKind::Saved,
                    "sign-in" => PasskeyKind::SignIn,
                    "unlock" => PasskeyKind::Unlock,
                    _ => return Err("unknown --passkey value".into()),
                });
            }
            "--verify" => {
                verify = Some(match val()?.as_str() {
                    "hidden" => Verify::Hidden,
                    "optional" => Verify::Optional,
                    "required" => Verify::Required,
                    _ => return Err("unknown --verify value".into()),
                });
            }
            "--website" => website = Some(val()?),
            "--origin" => origin = Some(val()?),
            "--account" => accounts.push(val()?),
            "--program" => program = Some(val()?),
            _ => return Err(format!("unknown argument {a}")),
        }
    }
    let kind = kind.ok_or("--passkey is required")?;
    // Unlocking comes before the vault's accounts can be read.
    if accounts.is_empty() && kind != PasskeyKind::Unlock {
        return Err("--account is required".into());
    }
    Ok(Request {
        client: String::new(),
        ask: Ask::Passkey {
            kind,
            website: website.ok_or("--website is required")?,
            origin: origin.ok_or("--origin is required")?,
            accounts,
            verify: verify.ok_or("--verify is required")?,
        },
        program,
    })
}

impl Request {
    /// Parse `--client NAME --scope full|autofill [--program PATH]`,
    /// `--client NAME --fill-card DESCRIPTION --origin ORIGIN [--program PATH]`
    /// `--use --key TITLE --purpose TEXT [--program PATH]` or
    /// `--secret-service [--command LINE] [--program PATH]`.
    pub fn from_args(args: &[String]) -> Result<Request, String> {
        if args.first().is_some_and(|a| a == "--passkey") {
            return passkey_args(args);
        }
        let mut client = None;
        let mut scope = None;
        let mut card = None;
        let mut origin = None;
        let mut program = None;
        let mut key = None;
        let mut purpose = None;
        let mut use_key = false;
        let mut app = false;
        let mut command = None;
        let mut login = None;
        let mut item = None;
        let mut like = None;
        let mut it = args.iter();
        while let Some(a) = it.next() {
            let mut val = || it.next().cloned().ok_or(format!("{a} needs a value"));
            match a.as_str() {
                "--client" => client = Some(val()?),
                "--scope" => scope = Some(val()?),
                "--fill-card" => card = Some(val()?),
                "--login" => login = Some(val()?),
                "--item" => item = Some(val()?),
                "--like" => like = Some(val()?),
                "--origin" => origin = Some(val()?),
                "--program" => program = Some(val()?),
                "--use" => use_key = true,
                "--key" => key = Some(val()?),
                "--purpose" => purpose = Some(val()?),
                "--secret-service" => app = true,
                "--command" => command = Some(val()?),
                _ => return Err(format!("unknown argument {a}")),
            }
        }
        if app {
            if use_key || client.is_some() || scope.is_some() || card.is_some() {
                return Err("--secret-service takes only --command and --program".into());
            }
            if origin.is_some() || key.is_some() || purpose.is_some() {
                return Err("--secret-service takes only --command and --program".into());
            }
            return Ok(Request {
                client: String::new(),
                ask: Ask::App { command },
                program,
            });
        }
        if command.is_some() {
            return Err("--command needs --secret-service".into());
        }
        if use_key {
            if client.is_some() || scope.is_some() || card.is_some() || origin.is_some() {
                return Err("--use takes only --key, --purpose and --program".into());
            }
            return Ok(Request {
                client: String::new(),
                ask: Ask::Use {
                    key: key.ok_or("--key is required")?,
                    purpose: purpose.ok_or("--purpose is required")?,
                },
                program,
            });
        }
        if key.is_some() || purpose.is_some() {
            return Err("--key and --purpose need --use".into());
        }
        if let Some(login) = login {
            if scope.is_some() || card.is_some() {
                return Err("--login takes --client, --item, --origin and --program".into());
            }
            let update = match login.as_str() {
                "fill" => false,
                "update" | "save" => login == "update",
                _ => return Err("--login is fill, update or save".into()),
            };
            if (login == "save" && like.is_none()) || (login == "fill" && like.is_some()) {
                return Err("--login save needs --like, and --login fill takes none".into());
            }
            return Ok(Request {
                client: client.ok_or("--client is required")?,
                ask: Ask::Login {
                    update,
                    item: item.ok_or("--item is required")?,
                    origin: origin.ok_or("--origin is required")?,
                    like,
                },
                program,
            });
        }
        if item.is_some() || like.is_some() {
            return Err("--item and --like need --login".into());
        }
        let ask = match (scope.as_deref(), card, origin) {
            (Some("autofill"), None, None) => Ask::Pair { autofill: true },
            (Some("full"), None, None) => Ask::Pair { autofill: false },
            (None, Some(card), Some(origin)) => Ask::FillCard { card, origin },
            (None, Some(_), None) => return Err("--fill-card needs --origin".into()),
            _ => {
                return Err("give --scope full|autofill, or --fill-card with --origin".into());
            }
        };
        Ok(Request {
            client: client.ok_or("--client is required")?,
            ask,
            program,
        })
    }

    /// The window title.
    pub fn title(&self) -> &'static str {
        match self.ask {
            Ask::Pair { .. } => "Secret Vault: approve pairing",
            Ask::FillCard { .. } => "Secret Vault: fill a card?",
            Ask::Login { like: Some(_), .. } => "Secret Vault: is this the real site?",
            Ask::Login { update: false, .. } => "Secret Vault: fill a login?",
            Ask::Login { update: true, .. } => "Secret Vault: update a password?",
            Ask::Use { .. } => "Secret Vault: approve key use",
            Ask::App { .. } => "Secret Vault: approve app passwords",
            Ask::Passkey { .. } => "Secret Vault: passkey",
        }
    }
}

/// The heading for a login saved or changed on a page that looks like the
/// saved site `like`.
fn lookalike_heading(update: bool, item: &str, like: &str) -> String {
    if update {
        format!("Change the password of {item} on a site that looks like {like}?")
    } else {
        format!("Save {item} on a site that looks like {like}?")
    }
}

/// The window's state; `answer` is set once the user (or the clock) decides.
pub struct Prompt {
    request: Request,
    opened: Instant,
    focused: bool,
    /// Since when the window has had the focus without a break.
    focus_since: Option<Instant>,
    styled: bool,
    /// The height the content needed on the last frame, in points.
    pub height: f32,
    pub answer: Option<bool>,
    /// Passkeys: the account chosen, what was typed to prove who the user
    /// is, and whether they chose a security key or phone instead.
    pub account: usize,
    pub typed: Zeroizing<String>,
    pub elsewhere: bool,
}

impl Prompt {
    pub fn new(request: Request) -> Prompt {
        Prompt {
            request,
            opened: Instant::now(),
            focused: false,
            focus_since: None,
            styled: false,
            height: 0.0,
            answer: None,
            account: 0,
            typed: Zeroizing::new(String::new()),
            elsewhere: false,
        }
    }

    /// What to print for `vaultd` after Allow on a passkey request: the
    /// account's number and, if typed, the line holding what was typed.
    pub fn passkey_output(&self) -> Option<Zeroizing<String>> {
        if !matches!(self.request.ask, Ask::Passkey { .. }) {
            return None;
        }
        let mut out = Zeroizing::new(format!("account={}\n", self.account));
        if !self.typed.is_empty() {
            out.push_str("typed:");
            out.push_str(&self.typed);
            out.push('\n');
        }
        Some(out)
    }

    /// For tests: act as if the window had had the focus for a while.
    #[doc(hidden)]
    pub fn skip_allow_delay(&mut self) {
        self.focus_since = Some(Instant::now() - ALLOW_DELAY);
    }

    /// Draw the window. Returns true once answered.
    pub fn show(&mut self, ui: &mut Ui) -> bool {
        if !self.styled {
            theme::apply(ui.ctx());
            self.styled = true;
        }
        if self.answer.is_none()
            && (ui.input(|i| i.key_pressed(Key::Escape)) || self.opened.elapsed() >= TIMEOUT)
        {
            self.answer = Some(false);
        }
        // Allow works only after the window has had the focus for a moment,
        // and starts over whenever the focus is lost.
        match ui.input(|i| i.viewport().focused) {
            Some(false) => self.focus_since = None,
            // Where the system does not say, count the window as focused.
            _ => {
                self.focus_since.get_or_insert_with(Instant::now);
            }
        }
        let allow_ready = allow_ready(self.focus_since.map(|t| t.elapsed()));
        let r = &self.request;
        let frame = egui::Frame::new()
            .fill(theme::SURFACE)
            .inner_margin(Margin::symmetric(28, 24));
        let panel = egui::CentralPanel::default().frame(frame).show(ui, |ui| {
            let wrap = |ui: &mut Ui, text: RichText| {
                ui.add(egui::Label::new(text).wrap());
            };
            ui.horizontal(|ui| {
                theme::lock_tile(ui, 32.0, false);
                ui.add_space(4.0);
                ui.label(RichText::new("Secret Vault").size(13.0).color(theme::MUTED));
            });
            ui.add_space(10.0);
            let heading = match &r.ask {
                Ask::Pair { .. } => {
                    format!("Allow \u{201c}{}\u{201d} to use your vault?", r.client)
                }
                Ask::FillCard { card, .. } => format!("Fill {card}?"),
                Ask::Login {
                    update,
                    item,
                    like: Some(like),
                    ..
                } => lookalike_heading(*update, item, like),
                Ask::Login {
                    update: false,
                    item,
                    ..
                } => format!("Fill {item} here?"),
                Ask::Login {
                    update: true, item, ..
                } => format!("Update the password of {item}?"),
                Ask::Use { key, .. } => format!("Use the key \u{201c}{key}\u{201d}?"),
                Ask::App { .. } => "Let this program use its saved app passwords?".into(),
                Ask::Passkey { kind, website, .. } => match kind {
                    PasskeyKind::Create => format!("Create a passkey for {website}?"),
                    PasskeyKind::SignIn => format!("Sign in to {website}?"),
                    PasskeyKind::Saved => format!("A passkey for {website} is already saved"),
                    PasskeyKind::Unlock => {
                        format!("Unlock Secret Vault to use a passkey on {website}?")
                    }
                },
            };
            // Whether Allow still waits for something to be typed.
            let mut missing = false;
            let mut entered = false;
            wrap(ui, theme::title(heading, 19.0));
            ui.add_space(2.0);
            match &r.ask {
                Ask::Pair { autofill } => {
                    wrap(
                        ui,
                        RichText::new(if *autofill {
                            "It will be able to fill your logins on websites that match them, \
                             and your cards and addresses on secure pages, and nothing else."
                        } else {
                            "It will be able to read, change and delete every item in your vault."
                        })
                        .color(theme::TEXT),
                    );
                }
                Ask::Login {
                    update,
                    origin,
                    like: Some(like),
                    ..
                } => {
                    wrap(
                        ui,
                        RichText::new(format!(
                            "\u{201c}{}\u{201d} asked to {} for a page on the address \
                             below. It looks like {like}, where you already have a login, but \
                             it is a different site:",
                            r.client,
                            if *update {
                                "change this login's password"
                            } else {
                                "save this login"
                            }
                        ))
                        .color(theme::TEXT),
                    );
                    wrap(ui, RichText::new(origin).monospace().color(theme::INK));
                }
                Ask::Login { update, origin, .. } => {
                    wrap(
                        ui,
                        RichText::new(if *update {
                            format!(
                                "\u{201c}{}\u{201d} asked to save a new password for this \
                                 login, sent by a page on:",
                                r.client
                            )
                        } else {
                            format!(
                                "\u{201c}{}\u{201d} asked to fill this login, which is saved \
                                 for another website, into a page on:",
                                r.client
                            )
                        })
                        .color(theme::TEXT),
                    );
                    wrap(ui, RichText::new(origin).monospace().color(theme::INK));
                }
                Ask::FillCard { origin, .. } => {
                    wrap(
                        ui,
                        RichText::new(format!(
                            "\u{201c}{}\u{201d} asked for the card number, expiry and \
                             security code, to fill into a page on:",
                            r.client
                        ))
                        .color(theme::TEXT),
                    );
                    wrap(ui, RichText::new(origin).monospace().color(theme::INK));
                }
                Ask::Use { purpose, .. } => {
                    wrap(
                        ui,
                        RichText::new(format!("To {purpose}.")).color(theme::TEXT),
                    );
                }
                Ask::App { command } => {
                    wrap(
                        ui,
                        RichText::new(
                            "It asked the Secret Service for passwords that apps keep in \
                             your vault, such as mail, chat and Wi-Fi passwords. If you \
                             allow it, it can read, change and delete those until vaultd \
                             restarts, but none of your other items.",
                        )
                        .color(theme::TEXT),
                    );
                    if let Some(c) = command {
                        wrap(ui, RichText::new(c).monospace().color(theme::INK));
                    }
                }
                Ask::Passkey {
                    kind,
                    origin,
                    accounts,
                    verify,
                    ..
                } => {
                    wrap(
                        ui,
                        RichText::new("Asked for by the page:").color(theme::TEXT),
                    );
                    wrap(ui, RichText::new(origin).monospace().color(theme::INK));
                    ui.add_space(4.0);
                    if *kind == PasskeyKind::Unlock {
                        wrap(
                            ui,
                            RichText::new(
                                "Your vault is locked. Unlock it here and Secret Vault \
                                 goes on with this website's request.",
                            )
                            .color(theme::TEXT),
                        );
                    } else if *kind == PasskeyKind::SignIn && accounts.len() > 1 {
                        for (n, name) in accounts.iter().enumerate() {
                            ui.radio_value(&mut self.account, n, name);
                        }
                    } else if let Some(name) = accounts.first() {
                        wrap(
                            ui,
                            RichText::new(format!("Account: {name}")).color(theme::INK),
                        );
                    }
                    if *verify != Verify::Hidden {
                        ui.add_space(4.0);
                        let label = ui.label(
                            RichText::new(if *kind == PasskeyKind::Unlock {
                                "Master password"
                            } else if *verify == Verify::Required {
                                "Master password (this website requires it)"
                            } else {
                                "Master password, to confirm it's you (optional)"
                            })
                            .color(theme::TEXT),
                        );
                        let field = ui
                            .add(
                                egui::TextEdit::singleline(&mut *self.typed)
                                    .password(true)
                                    .desired_width(f32::INFINITY),
                            )
                            .labelled_by(label.id);
                        if !self.focused {
                            field.request_focus();
                            self.focused = true;
                        }
                        entered = field.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
                        missing = *verify == Verify::Required && self.typed.is_empty();
                    }
                }
            }
            ui.add_space(8.0);
            egui::Frame::new()
                .fill(theme::GROUND)
                .stroke(egui::Stroke::new(1.0, theme::DIVIDER))
                .corner_radius(8)
                .inner_margin(Margin::symmetric(12, 10))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.spacing_mut().item_spacing.y = 3.0;
                    ui.label(
                        RichText::new("Program asking")
                            .size(12.0)
                            .color(theme::MUTED),
                    );
                    wrap(
                        ui,
                        RichText::new(r.program.as_deref().unwrap_or("unknown"))
                            .monospace()
                            .color(theme::INK),
                    );
                });
            ui.add_space(4.0);
            wrap(
                ui,
                RichText::new(match r.ask {
                    Ask::Passkey { .. } => {
                        "If you didn't just ask for this on that website, choose Cancel."
                    }
                    Ask::Pair { .. } => {
                        "If you didn't just connect something to your vault, choose Deny."
                    }
                    Ask::FillCard { .. } => {
                        "If you didn't just ask to fill a card on this site, choose Deny."
                    }
                    Ask::Login { like: Some(_), .. } => {
                        "Phishing sites copy real ones. Allow only if you are sure this is \
                         not a fake; otherwise choose Deny and leave the page."
                    }
                    Ask::Login { update: false, .. } => {
                        "Fill it only if you use this login on that website too."
                    }
                    Ask::Login { update: true, .. } => {
                        "If you didn't just change this password on that website, choose Deny."
                    }
                    Ask::Use { .. } => "If you didn't just start this, choose Deny.",
                    Ask::App { .. } => {
                        "Allowing one program allows every copy of it: for python3 or \
                         another interpreter, that is every script it runs."
                    }
                })
                .size(13.0)
                .color(theme::MUTED),
            );
            ui.add_space(12.0);
            ui.horizontal(|ui| {
                let left = TIMEOUT.saturating_sub(self.opened.elapsed()).as_secs();
                ui.label(
                    RichText::new(format!("Denies by itself in {left} s."))
                        .small()
                        .color(theme::MUTED),
                );
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let (yes, no) = match r.ask {
                        Ask::Passkey { kind, .. } => (
                            match kind {
                                PasskeyKind::Create => "Create",
                                PasskeyKind::SignIn => "Sign in",
                                PasskeyKind::Saved => "OK",
                                PasskeyKind::Unlock => "Unlock",
                            },
                            "Cancel",
                        ),
                        _ => ("Allow", "Deny"),
                    };
                    let ready = allow_ready && !missing;
                    if theme::primary(ui, ready, yes).clicked() || (entered && ready) {
                        self.answer = Some(true);
                    }
                    let deny = ui.add(
                        egui::Button::new(theme::bold(no)).min_size(egui::Vec2::new(84.0, 36.0)),
                    );
                    if !self.focused {
                        deny.request_focus();
                        self.focused = true;
                    }
                    if deny.clicked() {
                        self.answer = Some(false);
                    }
                });
            });
            if matches!(r.ask, Ask::Passkey { .. })
                && ui.link("Use a security key or phone instead").clicked()
            {
                self.elsewhere = true;
                self.answer = Some(false);
            }
            ui.min_rect().height()
        });
        // The window's height follows its text, which differs per request
        // and with the display's text size.
        self.height = panel.inner + 2.0 * 24.0;
        ui.ctx().request_repaint_after(if allow_ready {
            Duration::from_millis(500)
        } else {
            Duration::from_millis(100)
        });
        self.answer.is_some()
    }
}

/// Whether Allow may be used, given how long the window has had the focus
/// (`None`: it does not have it).
pub fn allow_ready(focused_for: Option<Duration>) -> bool {
    focused_for.is_some_and(|d| d >= ALLOW_DELAY)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allow_waits_for_a_steady_focus() {
        assert!(!allow_ready(None));
        assert!(!allow_ready(Some(Duration::ZERO)));
        assert!(!allow_ready(Some(ALLOW_DELAY - Duration::from_millis(1))));
        assert!(allow_ready(Some(ALLOW_DELAY)));
    }

    #[test]
    fn a_lookalike_update_says_change_password() {
        assert!(
            lookalike_heading(true, "Pay", "paypal.com").starts_with("Change the password of Pay")
        );
        assert!(lookalike_heading(false, "Pay", "paypal.com").starts_with("Save Pay"));
    }

    #[test]
    fn parses_login_windows() {
        let args = |s: &str| s.split_whitespace().map(String::from).collect::<Vec<_>>();
        let r = Request::from_args(&args(
            "--client browser --login update --item Shop --origin https://shop.example",
        ))
        .unwrap();
        assert_eq!(r.client, "browser");
        assert_eq!(
            r.ask,
            Ask::Login {
                update: true,
                item: "Shop".into(),
                origin: "https://shop.example".into(),
                like: None,
            }
        );
        let r = Request::from_args(&args(
            "--client browser --login save --item Pay --origin https://paypa1.com --like paypal.com",
        ))
        .unwrap();
        assert_eq!(
            r.ask,
            Ask::Login {
                update: false,
                item: "Pay".into(),
                origin: "https://paypa1.com".into(),
                like: Some("paypal.com".into()),
            }
        );
        assert!(Request::from_args(&args("--client b --login save --item x --origin o")).is_err());
        assert!(
            Request::from_args(&args(
                "--client b --login fill --item x --origin o --like y"
            ))
            .is_err()
        );
        assert!(Request::from_args(&args("--client b --login other --item x --origin o")).is_err());
        assert!(Request::from_args(&args("--client b --login fill --item x")).is_err());
        assert!(Request::from_args(&args("--client b --scope full --item x")).is_err());
    }

    #[test]
    fn an_unlock_window_lists_no_accounts() {
        let args: Vec<String> = "--passkey unlock --website example.com --origin \
                                 https://example.com --verify required"
            .split_whitespace()
            .map(String::from)
            .collect();
        let r = Request::from_args(&args).unwrap();
        assert!(matches!(
            r.ask,
            Ask::Passkey {
                kind: PasskeyKind::Unlock,
                verify: Verify::Required,
                ..
            }
        ));
        // Other passkey windows still need an account.
        let sign_in: Vec<String> = args
            .iter()
            .map(|a| {
                if a == "unlock" {
                    "sign-in".into()
                } else {
                    a.clone()
                }
            })
            .collect();
        assert!(Request::from_args(&sign_in).is_err());
    }

    #[test]
    fn parses_a_passkey_request_and_answers_it() {
        let args = |s: &str| s.split(' ').map(String::from).collect::<Vec<_>>();
        let line = "--passkey sign-in --website example.com --origin https://example.com \
                    --verify optional --account a --account b";
        let line = line.split_whitespace().collect::<Vec<_>>().join(" ");
        let r = Request::from_args(&args(&line)).unwrap();
        assert_eq!(
            r.ask,
            Ask::Passkey {
                kind: PasskeyKind::SignIn,
                website: "example.com".into(),
                origin: "https://example.com".into(),
                accounts: vec!["a".into(), "b".into()],
                verify: Verify::Optional,
            }
        );
        let mut p = Prompt::new(r);
        p.account = 1;
        assert_eq!(p.passkey_output().unwrap().as_str(), "account=1\n");
        assert!(Request::from_args(&args("--passkey create --website w")).is_err());
        assert!(Request::from_args(&args("--passkey nonsense")).is_err());
    }

    #[test]
    fn parses_what_vaultd_passes() {
        let args = |s: &str| s.split(' ').map(String::from).collect::<Vec<_>>();
        assert_eq!(
            Request::from_args(&args(
                "--client browser --scope autofill --program /usr/bin/x"
            )),
            Ok(Request {
                client: "browser".into(),
                ask: Ask::Pair { autofill: true },
                program: Some("/usr/bin/x".into()),
            })
        );
        assert_eq!(
            Request::from_args(&args(
                "--client browser --fill-card Travel --origin https://shop.example"
            ))
            .unwrap()
            .ask,
            Ask::FillCard {
                card: "Travel".into(),
                origin: "https://shop.example".into()
            }
        );
        assert_eq!(
            Request::from_args(&args(
                "--use --key laptop --purpose sign --program /usr/bin/ssh"
            )),
            Ok(Request {
                client: String::new(),
                ask: Ask::Use {
                    key: "laptop".into(),
                    purpose: "sign".into(),
                },
                program: Some("/usr/bin/ssh".into()),
            })
        );
        assert_eq!(
            Request::from_args(&args("--secret-service --program /usr/bin/x")),
            Ok(Request {
                client: String::new(),
                ask: Ask::App { command: None },
                program: Some("/usr/bin/x".into()),
            })
        );
        assert_eq!(
            Request::from_args(&args("--secret-service --command x"))
                .unwrap()
                .ask,
            Ask::App {
                command: Some("x".into())
            }
        );
        assert!(Request::from_args(&args("--secret-service --client x")).is_err());
        assert!(Request::from_args(&args("--secret-service --scope full")).is_err());
        assert!(Request::from_args(&args("--client x --scope full --command c")).is_err());
        assert!(Request::from_args(&args("--client x --fill-card Travel")).is_err());
        assert!(
            Request::from_args(&args(
                "--client x --scope full --fill-card T --origin https://a"
            ))
            .is_err()
        );
        assert!(Request::from_args(&args("--use --key laptop")).is_err());
        assert!(Request::from_args(&args("--use --key k --purpose p --scope full")).is_err());
        assert!(Request::from_args(&args("--client x --scope full --key k")).is_err());
        assert!(Request::from_args(&args("--client x --scope root")).is_err());
        assert!(Request::from_args(&args("--scope full")).is_err());
        assert!(Request::from_args(&args("--client x --scope full --evil")).is_err());
    }
}
