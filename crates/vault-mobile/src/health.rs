//! The Health page on the phones (docs/design/vault-health.md 2): the same
//! analysis as `vaultd`'s, over this person's own items. Only ids, titles
//! and links cross into Swift or Kotlin. The phones have no breach list yet.
//! Nothing here touches the network.

use vault_core::health::{self, Reason};
use vault_core::item::{ItemData, ItemKind};
use vault_core::{OsRandom, twofa};

use crate::{MobileError, R, VaultSession, hex, item_id, now};

/// A finding that can be dismissed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, uniffi::Enum)]
pub enum HealthReason {
    Reused,
    Weak,
    Old,
    TwoStep,
}

/// A login named in the report.
#[derive(Debug, Clone, uniffi::Record)]
pub struct HealthEntry {
    pub id: String,
    pub title: String,
    /// The site's `/.well-known/change-password`, to open in the browser.
    pub change_url: Option<String>,
    /// The login's own web address, offered beside it.
    pub site: Option<String>,
}

/// Logins that share one password.
#[derive(Debug, Clone, uniffi::Record)]
pub struct HealthGroup {
    pub items: Vec<HealthEntry>,
}

/// What [`VaultSession::health`] found.
#[derive(Debug, Clone, uniffi::Record)]
pub struct HealthSummary {
    pub checked: u32,
    pub reused: Vec<HealthGroup>,
    pub weak: Vec<HealthEntry>,
    pub old: Vec<HealthEntry>,
    pub two_step: Vec<HealthEntry>,
}

#[uniffi::export]
impl VaultSession {
    /// Reused, weak and old passwords and logins that could use two-step
    /// sign-in. Takes a moment on a large vault: call off the main thread.
    pub fn health(&self) -> HealthSummary {
        let logins: Vec<(String, ItemData)> = {
            let v = self.lock();
            v.item_ids()
                .filter_map(|id| Self::read(&v, id).ok().map(|i| (hex(id), i)))
                .filter(|(_, i)| i.kind == ItemKind::Login)
                .collect()
        };
        report(&logins, now())
    }

    /// Stop showing one finding for one item. Save the file afterwards.
    pub fn dismiss_health(&self, id: String, reason: HealthReason) -> R<()> {
        let id = item_id(&id)?;
        let mut v = self.lock();
        let mut item = Self::read(&v, &id)?;
        match reason {
            HealthReason::Reused => Reason::Reused,
            HealthReason::Weak => Reason::Weak,
            HealthReason::Old => Reason::Old,
            HealthReason::TwoStep => Reason::TwoStep,
        }
        .dismiss(&mut item);
        item.modified = now();
        v.put_item(&mut OsRandom, &id, &item.to_bytes())
            .map_err(MobileError::from)
    }
}

fn report(logins: &[(String, ItemData)], now: u64) -> HealthSummary {
    let input: Vec<health::Login<'_>> = logins
        .iter()
        .map(|(_, it)| health::Login {
            title: &it.title,
            password: &it.password,
            changed: it
                .password_history()
                .first()
                .map_or(it.modified, |(t, _)| *t),
            has_totp: it.totp.is_some(),
            has_url: !it.urls.is_empty(),
        })
        .collect();
    let r = health::analyze(&input, now, &mut |p, title| {
        zxcvbn::zxcvbn(health::judged(p), &[title]).score() < zxcvbn::Score::Three
    });
    let entry = |i: usize| {
        let (id, it) = &logins[i];
        HealthEntry {
            id: id.clone(),
            title: it.title.clone(),
            change_url: it
                .urls
                .first()
                .and_then(|u| twofa::change_password_url(&u.url)),
            site: it
                .urls
                .iter()
                .map(|u| u.url.clone())
                .find(|u| u.starts_with("https://") || u.starts_with("http://")),
        }
    };
    let keep = |v: &[usize], reason: Reason| -> Vec<HealthEntry> {
        v.iter()
            .filter(|&&i| !reason.is_dismissed(&logins[i].1))
            .map(|&i| entry(i))
            .collect()
    };
    let two_step: Vec<usize> = (0..logins.len())
        .filter(|&i| {
            let it = &logins[i].1;
            it.totp.is_none() && it.urls.iter().any(|u| twofa::supports_totp(&u.url))
        })
        .collect();
    HealthSummary {
        checked: u32::try_from(logins.len()).unwrap_or(u32::MAX),
        reused: r
            .reused
            .iter()
            .map(|g| keep(g, Reason::Reused))
            .filter(|g| g.len() > 1)
            .map(|items| HealthGroup { items })
            .collect(),
        weak: keep(&r.weak, Reason::Weak),
        old: keep(&r.old, Reason::Old),
        two_step: keep(&two_step, Reason::TwoStep),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vault_core::item::UrlEntry;

    fn login(title: &str, url: &str, password: &str) -> (String, ItemData) {
        let mut it = ItemData::new(ItemKind::Login, title);
        it.password = password.to_owned();
        it.urls.push(UrlEntry {
            url: url.to_owned(),
            mode: Default::default(),
            allow_http: false,
        });
        (title.to_owned(), it)
    }

    #[test]
    fn groups_and_dismissals() {
        let shared = format!("z{}", std::process::id()).repeat(3);
        let mut logins = vec![
            login("a", "https://github.com/login", &shared),
            login("b", "https://bank.example", &shared),
        ];
        let r = report(&logins, 0);
        assert_eq!((r.checked, r.reused.len(), r.two_step.len()), (2, 1, 1));
        assert_eq!(
            r.two_step[0].change_url.as_deref(),
            Some("https://github.com/.well-known/change-password")
        );
        Reason::Reused.dismiss(&mut logins[1].1);
        Reason::TwoStep.dismiss(&mut logins[0].1);
        let r = report(&logins, 0);
        assert!(r.reused.is_empty() && r.two_step.is_empty());
    }
}
