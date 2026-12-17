//! Password health (docs/design/vault-health.md): reused, weak and old
//! passwords and logins without a one-time code. Runs where the items are
//! (in `vaultd`), so a client receives item ids and reasons, never the
//! passwords. Nothing here touches the network: the vault never sends a
//! password, a hash of one or a hash prefix anywhere.

use std::collections::BTreeMap;

use crate::item::{CustomField, FieldKind, ItemData};

/// A finding the person can dismiss for one item. Kept in the item as the
/// hidden field `Vault health dismissed <reason>`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    /// Likely breached.
    Breached,
    /// Reused password.
    Reused,
    /// Weak password.
    Weak,
    /// Old password.
    Old,
    /// Two-step sign-in available (and "website but no one-time code").
    TwoStep,
}

impl Reason {
    /// The name of the item field that records the dismissal.
    pub fn field(self) -> &'static str {
        match self {
            Reason::Breached => "Vault health dismissed breached",
            Reason::Reused => "Vault health dismissed reused",
            Reason::Weak => "Vault health dismissed weak",
            Reason::Old => "Vault health dismissed old",
            Reason::TwoStep => "Vault health dismissed two-step",
        }
    }

    /// Whether this finding was dismissed on `item`.
    pub fn is_dismissed(self, item: &ItemData) -> bool {
        item.fields.iter().any(|f| f.name == self.field())
    }

    /// Record the dismissal on `item` (the caller saves it).
    pub fn dismiss(self, item: &mut ItemData) {
        if !self.is_dismissed(item) {
            item.fields.push(CustomField {
                name: self.field().to_owned(),
                value: "yes".to_owned(),
                kind: FieldKind::Hidden,
            });
        }
    }
}

/// The part of a stored password whose strength the health check judges.
/// zxcvbn's cost grows much faster than the length (half a second for 100
/// look-alike symbols), and the caller answers nothing else meanwhile; 32
/// characters take milliseconds and are plenty to tell a weak one.
pub fn judged(p: &str) -> &str {
    const MOST: usize = 32;
    p.char_indices().nth(MOST).map_or(p, |(i, _)| &p[..i])
}

/// A password counts as old after this long (seconds).
pub const OLD_AFTER: u64 = 365 * 86_400;

/// One login to check. Borrowed from the decrypted item, so no extra copy
/// of the password is made.
pub struct Login<'a> {
    /// The item's title, also given to the strength check as a word the
    /// person might have used in the password.
    pub title: &'a str,
    /// The current password; empty means none.
    pub password: &'a str,
    /// When the password last changed (seconds since the Unix epoch), from
    /// the password history if there is one, else the item's `modified`;
    /// 0 when unknown.
    pub changed: u64,
    /// The login has a one-time code.
    pub has_totp: bool,
    /// The login has a website.
    pub has_url: bool,
}

/// What [`analyze`] found, as indexes into the logins, in input order.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    /// Groups of logins that share one password.
    pub reused: Vec<Vec<usize>>,
    /// Easy to guess.
    pub weak: Vec<usize>,
    /// Not changed for over [`OLD_AFTER`].
    pub old: Vec<usize>,
    /// A website but no one-time code.
    pub no_code: Vec<usize>,
}

/// Check `logins` at time `now`. `is_weak(password, title)` is the strength
/// check (in `vaultd` the same zxcvbn rule as for new master passwords).
pub fn analyze(
    logins: &[Login<'_>],
    now: u64,
    is_weak: &mut dyn FnMut(&str, &str) -> bool,
) -> Report {
    let mut r = Report::default();
    let mut by_password: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (i, l) in logins.iter().enumerate() {
        if l.has_url && !l.has_totp {
            r.no_code.push(i);
        }
        if l.password.is_empty() {
            continue;
        }
        by_password.entry(l.password).or_default().push(i);
        if is_weak(l.password, l.title) {
            r.weak.push(i);
        }
        if l.changed != 0 && now.saturating_sub(l.changed) > OLD_AFTER {
            r.old.push(i);
        }
    }
    r.reused = by_password.into_values().filter(|v| v.len() > 1).collect();
    r.reused.sort();
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A distinct value that differs per run and per call; no constant is used
    /// as a password.
    fn sample() -> String {
        use std::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(0);
        format!(
            "sample-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )
    }

    fn login<'a>(title: &'a str, password: &'a str, changed: u64, totp: bool) -> Login<'a> {
        Login {
            title,
            password,
            changed,
            has_totp: totp,
            has_url: true,
        }
    }

    #[test]
    fn finds_reused_weak_old_and_codeless_logins() {
        let now = 3 * OLD_AFTER;
        let (a, b, c, none) = (sample(), sample(), sample(), String::new());
        let l = vec![
            login("Mail", &a, now, true),
            login("Bank", &b, now, false),
            login("Forum", &c, now, true),
            login("Shop", &b, now - OLD_AFTER - 1, true),
            login("Empty", &none, 0, true),
        ];
        let r = analyze(&l, now, &mut |p, _| p == c);
        assert_eq!(r.reused, vec![vec![1, 3]]);
        assert_eq!(r.weak, vec![2]);
        assert_eq!(r.old, vec![3]);
        assert_eq!(r.no_code, vec![1]);
    }

    #[test]
    fn edge_cases() {
        // Exactly a year old is not old yet; a time in the future is not old;
        // unknown (0) is never old.
        let now = 2 * OLD_AFTER;
        let (x1, x2, x3) = (sample(), sample(), sample());
        let l = vec![
            login("A", &x1, now - OLD_AFTER, true),
            login("B", &x2, now + 10, true),
            login("C", &x3, 0, true),
        ];
        let r = analyze(&l, now, &mut |_, _| false);
        assert!(r.old.is_empty());
        // Empty passwords are never "reused" with each other, nor checked
        // for strength; a login without a website is never "no code".
        let mut asked = 0;
        let (none, p) = (String::new(), sample());
        let l = vec![
            login("A", &none, 1, true),
            login("B", &none, 1, true),
            Login {
                has_url: false,
                ..login("C", &p, 1, false)
            },
        ];
        let r = analyze(&l, now, &mut |_, _| {
            asked += 1;
            true
        });
        assert!(r.reused.is_empty());
        assert_eq!(asked, 1);
        assert!(r.no_code.is_empty());
        assert_eq!(analyze(&[], now, &mut |_, _| true), Report::default());
    }

    #[test]
    fn three_way_reuse_is_one_group() {
        let (same, other) = (sample(), sample());
        let l = vec![
            login("A", &same, 1, true),
            login("B", &other, 1, true),
            login("C", &same, 1, true),
            login("D", &same, 1, true),
            login("E", &other, 1, true),
        ];
        let r = analyze(&l, 1, &mut |_, _| false);
        assert_eq!(r.reused, vec![vec![0, 2, 3], vec![1, 4]]);
    }
}

#[cfg(test)]
mod dismiss_tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    /// A distinct value that differs per run and per call; no constant is used
    /// as a password.
    fn sample() -> String {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        format!(
            "dismiss-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        )
    }

    fn all_reasons() -> [Reason; 5] {
        [
            Reason::Breached,
            Reason::Reused,
            Reason::Weak,
            Reason::Old,
            Reason::TwoStep,
        ]
    }

    /// An item carrying no fields at all, so nothing is dismissed on it.
    fn item() -> ItemData {
        let mut it = ItemData::default();
        it.fields = Vec::new();
        it
    }

    fn login<'a>(title: &'a str, password: &'a str, changed: u64, totp: bool) -> Login<'a> {
        Login {
            title,
            password,
            changed,
            has_totp: totp,
            has_url: true,
        }
    }

    /// What the person is left with: the findings whose reason was not
    /// dismissed on the item, and reuse groups that fell below two logins.
    fn visible(report: &Report, items: &[ItemData]) -> Report {
        let mut out = Report::default();
        for group in &report.reused {
            let kept: Vec<usize> = group
                .iter()
                .copied()
                .filter(|i| !Reason::Reused.is_dismissed(&items[*i]))
                .collect();
            if kept.len() > 1 {
                out.reused.push(kept);
            }
        }
        out.reused.sort();
        for i in &report.weak {
            if !Reason::Weak.is_dismissed(&items[*i]) {
                out.weak.push(*i);
            }
        }
        for i in &report.old {
            if !Reason::Old.is_dismissed(&items[*i]) {
                out.old.push(*i);
            }
        }
        for i in &report.no_code {
            if !Reason::TwoStep.is_dismissed(&items[*i]) {
                out.no_code.push(*i);
            }
        }
        out
    }

    #[test]
    fn every_reason_has_its_own_field_name() {
        let mut names: Vec<&str> = all_reasons().iter().copied().map(Reason::field).collect();
        assert_eq!(names.len(), all_reasons().len());
        names.sort_unstable();
        for pair in names.windows(2) {
            assert_ne!(pair[0], pair[1], "two reasons share one field name");
        }
        for r in all_reasons() {
            let mut it = item();
            assert!(!r.is_dismissed(&it));
            r.dismiss(&mut it);
            assert_eq!(it.fields.len(), 1);
            assert_eq!(it.fields[0].name, r.field());
            assert_eq!(it.fields[0].value, "yes");
            assert_eq!(it.fields[0].kind, FieldKind::Hidden);
            assert!(r.is_dismissed(&it));
        }
    }

    #[test]
    fn dismissing_twice_records_one_field() {
        let mut it = item();
        for r in all_reasons() {
            r.dismiss(&mut it);
            r.dismiss(&mut it);
            r.dismiss(&mut it);
            assert!(r.is_dismissed(&it));
            assert_eq!(
                it.fields.iter().filter(|f| f.name == r.field()).count(),
                1,
                "{} recorded more than once",
                r.field()
            );
        }
        assert_eq!(it.fields.len(), all_reasons().len());
        let mut names: Vec<&str> = it.fields.iter().map(|f| f.name.as_str()).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), all_reasons().len());
    }

    #[test]
    fn one_dismissal_does_not_hide_the_others() {
        let mut it = item();
        Reason::Breached.dismiss(&mut it);
        for r in all_reasons() {
            assert_eq!(r.is_dismissed(&it), r == Reason::Breached);
        }
        assert_eq!(it.fields.len(), 1);
        for r in all_reasons() {
            r.dismiss(&mut it);
        }
        assert_eq!(it.fields.len(), all_reasons().len());
        assert!(all_reasons().iter().all(|r| r.is_dismissed(&it)));
    }

    #[test]
    fn dismissed_findings_are_hidden_and_shrunk_groups_drop_out() {
        let now = 3 * OLD_AFTER;
        let (a, b, c) = (sample(), sample(), sample());
        let l = vec![
            login("Mail", &a, now, true),
            login("Bank", &a, now - OLD_AFTER - 1, false),
            login("Forum", &b, now, true),
            login("Shop", &b, now, false),
            login("News", &b, now - OLD_AFTER - 1, true),
            login("Alone", &c, now, true),
        ];
        let r = analyze(&l, now, &mut |p, _| p == b);
        assert_eq!(r.reused, vec![vec![0, 1], vec![2, 3, 4]]);
        assert_eq!(r.weak, vec![2, 3, 4]);
        assert_eq!(r.old, vec![1, 4]);
        assert_eq!(r.no_code, vec![1, 3]);

        let mut items: Vec<ItemData> = (0..l.len()).map(|_| item()).collect();
        Reason::Reused.dismiss(&mut items[0]);
        Reason::Old.dismiss(&mut items[1]);
        Reason::Weak.dismiss(&mut items[3]);
        Reason::TwoStep.dismiss(&mut items[3]);
        Reason::Reused.dismiss(&mut items[4]);

        let shown = visible(&r, &items);
        // [0, 1] lost a member and is gone; [2, 3, 4] still has two.
        assert_eq!(shown.reused, vec![vec![2, 3]]);
        assert_eq!(shown.weak, vec![2, 4]);
        assert_eq!(shown.old, vec![4]);
        assert_eq!(shown.no_code, vec![1]);
    }

    #[test]
    fn dismissing_every_reason_hides_every_finding() {
        let now = 2 * OLD_AFTER;
        let a = sample();
        let b = a.clone();
        let l = vec![
            login("Mail", &a, now - OLD_AFTER - 1, false),
            login("Bank", &b, now - OLD_AFTER - 1, false),
        ];
        let r = analyze(&l, now, &mut |_, _| true);
        assert_eq!(r.reused, vec![vec![0, 1]]);
        assert_eq!(r.weak, vec![0, 1]);
        assert_eq!(r.old, vec![0, 1]);
        assert_eq!(r.no_code, vec![0, 1]);

        let mut items: Vec<ItemData> = (0..l.len()).map(|_| item()).collect();
        for it in &mut items {
            for reason in all_reasons() {
                reason.dismiss(it);
            }
        }
        assert_eq!(visible(&r, &items), Report::default());
    }
}
