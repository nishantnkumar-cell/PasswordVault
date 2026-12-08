//! Phishing defence for the browser plugin (docs/browser.md).
//!
//! Two decisions, both made here so the daemon enforces them whatever the
//! extension does:
//!
//! - [`check_page`]: whether a page should be trusted with logins, by
//!   comparing its registrable domain (eTLD+1, public suffix list) with the
//!   registrable domains of saved logins. A page that is not one of them
//!   but looks like one (UTS #39 confusables, mixed alphabets, a typo, or
//!   the saved name in front of another site) is a lookalike; bare IP
//!   addresses and plain `http` pages are flagged too.
//! - [`Reuse`]: whether a password typed into a page is one saved for
//!   another site, compared in constant time.

use std::net::IpAddr;

use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use unicode_security::{RestrictionLevel, RestrictionLevelDetection, skeleton};
use vault_core::origin::Origin;
use vault_ipc::{Lookalike, PageWarning};
use zeroize::Zeroizing;

/// A site with saved logins: its registrable domain and that domain's own
/// label (without the public suffix), as Unicode and folded.
struct Site {
    domain: String,
    label: String,
    folded: String,
}

impl Site {
    fn of(o: &Origin) -> Option<Site> {
        let domain = o.registrable_domain()?;
        let label = unicode_label(own_label(domain)?);
        Some(Site {
            domain: domain.to_owned(),
            folded: fold(&label),
            label,
        })
    }
}

/// The registrable domain's own label: `paypal` in `paypal.co.uk`.
fn own_label(domain: &str) -> Option<&str> {
    let suffix = psl::suffix_str(domain)?;
    let label = domain.strip_suffix(suffix)?.strip_suffix('.')?;
    (!label.is_empty() && !label.contains('.')).then_some(label)
}

/// A host label in Unicode: punycode (`xn--`) decoded.
fn unicode_label(label: &str) -> String {
    label
        .strip_prefix("xn--")
        .and_then(idna::punycode::decode_to_string)
        .unwrap_or_else(|| label.to_owned())
}

/// What a label looks like: its UTS #39 skeleton, lowercased, with the
/// swaps the confusables table leaves out of lowercase text (`0` and `o`,
/// `1`, `i` and `l`) and with `rn` read as `m`.
fn fold(label: &str) -> String {
    let s: String = skeleton(label)
        .flat_map(char::to_lowercase)
        .map(|c| match c {
            '0' => 'o',
            '1' | 'i' | '|' => 'l',
            c => c,
        })
        .collect();
    // The skeleton spells `m` as `rn`; spell both the same way.
    s.replace("rn", "m").replace("vv", "w")
}

/// Whether a label mixes alphabets beyond what UTS #39 calls highly
/// restrictive (Latin with Han and Japanese or Korean is fine; Latin with
/// Cyrillic is not).
fn mixed_script(label: &str) -> bool {
    let letters: String = label
        .chars()
        .filter(|c| *c != '-' && !c.is_ascii_digit())
        .collect();
    !letters.is_empty()
        && letters.as_str().detect_restriction_level() > RestrictionLevel::HighlyRestrictive
}

/// Edit distance (insert, delete, substitute, swap two neighbours) between
/// `a` and `b`, or `None` when it is more than `max`.
fn distance(a: &str, b: &str, max: usize) -> Option<usize> {
    let (a, b): (Vec<char>, Vec<char>) = (a.chars().collect(), b.chars().collect());
    if a.len().abs_diff(b.len()) > max {
        return None;
    }
    let w = b.len() + 1;
    let mut d = vec![0usize; (a.len() + 1) * w];
    for i in 0..=a.len() {
        for j in 0..=b.len() {
            d[i * w + j] = if i == 0 {
                j
            } else if j == 0 {
                i
            } else {
                let cost = usize::from(a[i - 1] != b[j - 1]);
                let mut v = (d[(i - 1) * w + j] + 1)
                    .min(d[i * w + j - 1] + 1)
                    .min(d[(i - 1) * w + j - 1] + cost);
                if i > 1 && j > 1 && a[i - 1] == b[j - 2] && a[i - 2] == b[j - 1] {
                    v = v.min(d[(i - 2) * w + j - 2] + 1);
                }
                v
            };
        }
    }
    Some(d[a.len() * w + b.len()]).filter(|n| *n <= max)
}

/// How many edits still count as a typo of a name this long: none for
/// short names (too many real sites are a letter apart), one from five
/// letters, two from eight.
fn typo_budget(len: usize) -> usize {
    match len {
        0..=4 => 0,
        5..=7 => 1,
        _ => 2,
    }
}

/// Shortest saved name looked for inside another site's address; shorter
/// ones (`mail`, `bank`) are everyday words.
const MIN_BRAND: usize = 5;

/// The host's IP address, if it is one.
fn ip_host(host: &str) -> Option<IpAddr> {
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .parse()
        .ok()
}

fn is_localhost(o: &Origin) -> bool {
    o.host == "localhost" || o.host.ends_with(".localhost")
}

/// How `page` imitates `saved`, if it does. `page` is not `saved`'s site.
fn imitates(
    page: &Origin,
    page_site: Option<&Site>,
    path: &str,
    saved: &Site,
) -> Option<Lookalike> {
    let mut found = None;
    let mut note = |l: Lookalike| found = Some(found.map_or(l, |f: Lookalike| f.min(l)));
    if let Some(p) = page_site {
        // Same name, another suffix (amazon.de, amazon.com) is usually the
        // same company: only a name that differs in its letters counts.
        if p.label != saved.label {
            if p.folded == saved.folded {
                note(Lookalike::Confusable);
            } else if let Some(n) = distance(&p.folded, &saved.folded, 2) {
                if mixed_script(&p.label) && n <= 2 {
                    note(Lookalike::MixedScript);
                } else if n <= typo_budget(saved.folded.chars().count()) {
                    note(Lookalike::Typo);
                }
            }
        }
        // The saved name as one word of the name: paypal-secure.com.
        if p.label.contains('-') && brand_in(&p.label, saved) {
            note(Lookalike::BrandElsewhere);
        }
    }
    // The saved name in front of another site: paypal.com.evil.example,
    // accounts-google.com.example, login.paypal.evil.example.
    let front = page_site
        .and_then(|p| page.host.strip_suffix(p.domain.as_str()))
        .map(|f| f.trim_end_matches('.'))
        .unwrap_or("");
    if !front.is_empty() {
        let dotted = format!(".{front}.");
        if dotted.contains(&format!(".{}.", saved.domain)) {
            note(Lookalike::BrandElsewhere);
        }
        if front.split('.').any(|l| brand_in(&unicode_label(l), saved)) {
            note(Lookalike::BrandElsewhere);
        }
    }
    // The saved site's address in the path: evil.example/www.paypal.com/.
    let path = path.to_ascii_lowercase();
    if path
        .split('/')
        .any(|seg| seg == saved.domain || seg.ends_with(&format!(".{}", saved.domain)))
    {
        note(Lookalike::BrandElsewhere);
    }
    found
}

/// Whether one hyphen-separated word of `label` looks like `saved`'s name.
fn brand_in(label: &str, saved: &Site) -> bool {
    saved.folded.chars().count() >= MIN_BRAND && label.split('-').any(|w| fold(w) == saved.folded)
}

/// Whether the page at `origin` (with URL path `path`) should be trusted
/// with logins, given the URLs of saved logins. `None` means it may be:
/// it is a saved site, or it looks like none of them. A page with a login
/// saved for exactly its origin is always trusted.
pub fn check_page<'a>(
    origin: &str,
    path: &str,
    saved_urls: impl IntoIterator<Item = &'a str>,
) -> Result<Option<PageWarning>, String> {
    let page = Origin::parse(origin).ok_or("that is not a web page")?;
    let saved: Vec<Origin> = saved_urls.into_iter().filter_map(Origin::parse).collect();
    if saved.contains(&page) {
        return Ok(None);
    }
    let page_site = Site::of(&page);
    let same_site = page
        .registrable_domain()
        .is_some_and(|d| saved.iter().any(|s| s.registrable_domain() == Some(d)));
    if !same_site {
        let mut sites: Vec<Site> = saved.iter().filter_map(Site::of).collect();
        sites.sort_by(|a, b| a.domain.cmp(&b.domain));
        sites.dedup_by(|a, b| a.domain == b.domain);
        let best = sites
            .iter()
            .filter_map(|s| imitates(&page, page_site.as_ref(), path, s).map(|l| (l, s)))
            .min_by_key(|(l, _)| *l);
        if let Some((why, s)) = best {
            return Ok(Some(PageWarning::Lookalike {
                saved: s.domain.clone(),
                why,
            }));
        }
    }
    if ip_host(&page.host).is_some() {
        return Ok(Some(PageWarning::IpAddress));
    }
    if page.scheme != "https" && !is_localhost(&page) {
        return Ok(Some(PageWarning::NotHttps));
    }
    if page
        .host
        .split('.')
        .any(|l| l.starts_with("xn--") && mixed_script(&unicode_label(l)))
    {
        return Ok(Some(PageWarning::MixedScript));
    }
    Ok(None)
}

/// Whether a saved URL is for the same site as `page`: the same registrable
/// domain, or for hosts without one (IP addresses, `localhost`) the same
/// host.
pub fn same_site(page: &Origin, url: &str) -> bool {
    let Some(o) = Origin::parse(url) else {
        return false;
    };
    match (page.registrable_domain(), o.registrable_domain()) {
        (Some(a), Some(b)) => a == b,
        _ => page.host == o.host,
    }
}

/// The site a saved URL names, for the reuse warning.
pub fn site_name(url: &str) -> Option<String> {
    let o = Origin::parse(url)?;
    Some(o.registrable_domain().unwrap_or(&o.host).to_owned())
}

/// A typed password being compared with saved ones. Only its SHA-256
/// digest is kept, zeroized on drop; each comparison hashes the saved
/// password the same way and compares the digests in constant time, so
/// neither the length nor the first differing byte shows in the timing.
pub struct Reuse {
    typed: Zeroizing<[u8; 32]>,
}

impl Reuse {
    pub fn new(password: &str) -> Reuse {
        Reuse {
            typed: Zeroizing::new(Sha256::digest(password.as_bytes()).into()),
        }
    }

    /// Whether `saved` is the typed password.
    pub fn matches(&self, saved: &str) -> bool {
        let d: Zeroizing<[u8; 32]> = Zeroizing::new(Sha256::digest(saved.as_bytes()).into());
        d.ct_eq(&*self.typed).into()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check(page: &str, saved: &[&str]) -> Option<PageWarning> {
        check_page(page, "/", saved.iter().copied()).unwrap()
    }

    fn lookalike(saved: &str, why: Lookalike) -> Option<PageWarning> {
        Some(PageWarning::Lookalike {
            saved: saved.into(),
            why,
        })
    }

    const SAVED: &[&str] = &[
        "https://www.apple.com",
        "https://www.paypal.com/signin",
        "https://login.microsoftonline.com",
        "https://account.microsoft.com",
        "https://accounts.google.com",
        "https://www.amazon.co.uk",
        "https://github.com",
        "https://www.ebay.com",
        "https://bank.example.org",
    ];

    #[test]
    fn real_world_phishing_patterns_are_lookalikes() {
        use Lookalike::*;
        let cases: &[(&str, Option<PageWarning>)] = &[
            // Cyrillic "а" (U+0430) for the Latin "a" in apple.com.
            (
                "https://\u{0430}pple.com",
                lookalike("apple.com", Confusable),
            ),
            (
                "https://xn--pple-43d.com",
                lookalike("apple.com", Confusable),
            ),
            // All-Cyrillic "аррӏе": one script, still the same skeleton.
            (
                "https://xn--80ak6aa92e.com",
                lookalike("apple.com", Confusable),
            ),
            // Digit for letter, and rn for m.
            ("https://paypa1.com", lookalike("paypal.com", Confusable)),
            (
                "https://www.paypa1.com",
                lookalike("paypal.com", Confusable),
            ),
            (
                "https://rnicrosoft.com",
                lookalike("microsoft.com", Confusable),
            ),
            (
                "https://micros0ft.com",
                lookalike("microsoft.com", Confusable),
            ),
            ("https://g00gle.com", lookalike("google.com", Confusable)),
            (
                "https://amaz0n.co.uk",
                lookalike("amazon.co.uk", Confusable),
            ),
            // Typos: one or two letters off.
            ("https://paypall.com", lookalike("paypal.com", Typo)),
            ("https://pyapal.com", lookalike("paypal.com", Typo)),
            ("https://microsfot.com", lookalike("microsoft.com", Typo)),
            ("https://micrsft.com", lookalike("microsoft.com", Typo)),
            ("https://githubb.com", lookalike("github.com", Typo)),
            // The saved site in front of, or inside, another one.
            (
                "https://paypal.com.evil.example",
                lookalike("paypal.com", BrandElsewhere),
            ),
            (
                "https://accounts-google.com.example",
                lookalike("google.com", BrandElsewhere),
            ),
            (
                "https://www.paypal.com.secure-login.net",
                lookalike("paypal.com", BrandElsewhere),
            ),
            (
                "https://ebay.com.verify.example",
                lookalike("ebay.com", BrandElsewhere),
            ),
            (
                "https://paypal-secure.com",
                lookalike("paypal.com", BrandElsewhere),
            ),
            (
                "https://login.paypal.evil.example",
                lookalike("paypal.com", BrandElsewhere),
            ),
            (
                "https://apple.evil.example",
                lookalike("apple.com", BrandElsewhere),
            ),
        ];
        for (page, want) in cases {
            assert_eq!(&check(page, SAVED), want, "{page}");
        }
        // The saved site's address in the path.
        assert_eq!(
            check_page(
                "https://evil.example",
                "/www.paypal.com/signin",
                SAVED.iter().copied()
            )
            .unwrap(),
            lookalike("paypal.com", BrandElsewhere)
        );
    }

    #[test]
    fn mixed_script_addresses_are_flagged() {
        // Cyrillic "х" in an otherwise Latin name close to a saved one.
        assert_eq!(
            check("https://git\u{0445}ub.com", SAVED),
            lookalike("github.com", Lookalike::MixedScript)
        );
        // Mixed alphabets with no saved site near: flagged on its own.
        assert_eq!(
            check("https://\u{0441}h\u{0435}ck-ab.com", SAVED),
            Some(PageWarning::MixedScript)
        );
        // One script, or Latin with Japanese (highly restrictive), is not.
        assert_eq!(
            check(
                "https://\u{043f}\u{0440}\u{0438}\u{043c}\u{0435}\u{0440}.\u{0440}\u{0444}",
                SAVED
            ),
            None
        );
        assert_eq!(check("https://abc\u{65e5}\u{672c}.jp", SAVED), None);
    }

    #[test]
    fn ip_addresses_and_plain_http_are_flagged() {
        assert_eq!(
            check("https://192.0.2.7", SAVED),
            Some(PageWarning::IpAddress)
        );
        assert_eq!(
            check("http://192.0.2.7:8080", SAVED),
            Some(PageWarning::IpAddress)
        );
        assert_eq!(
            check("https://[2001:db8::1]", SAVED),
            Some(PageWarning::IpAddress)
        );
        assert_eq!(
            check("http://example.net", SAVED),
            Some(PageWarning::NotHttps)
        );
        // http on a saved site is still flagged.
        assert_eq!(
            check("http://www.paypal.com", SAVED),
            Some(PageWarning::NotHttps)
        );
        // ...unless a login is saved for exactly that origin.
        assert_eq!(
            check("http://192.0.2.7:8080", &["http://192.0.2.7:8080/login"]),
            None
        );
        assert_eq!(check("http://router.lan", &["http://router.lan/"]), None);
        // localhost is for testing on this computer.
        assert_eq!(check("http://localhost:3000", SAVED), None);
        assert!(check_page("ftp://x.example", "/", SAVED.iter().copied()).is_err());
    }

    #[test]
    fn true_negatives() {
        let cases = [
            // The saved sites themselves and their other subdomains.
            "https://www.apple.com",
            "https://apple.com",
            "https://appleid.apple.com",
            "https://www.paypal.com",
            "https://paypal.com",
            "https://accounts.google.com",
            "https://mail.google.com",
            "https://login.microsoftonline.com",
            "https://login.live.com",
            "https://www.amazon.co.uk",
            "https://smile.amazon.co.uk",
            "https://gist.github.com",
            "https://other.bank.example.org",
            // Unrelated sites.
            "https://example.com",
            "https://wikipedia.org",
            "https://gitlab.com",
            "https://etsy.com",
            "https://news.ycombinator.com",
            "https://www.bbc.co.uk",
            // The same name under another suffix is usually the same company.
            "https://www.amazon.de",
            "https://www.paypal.co.uk",
            // Names of other companies that merely contain a saved one.
            "https://applebees.com",
            "https://googleapis.com",
            // Unicode names of one script.
            "https://xn--mnchen-3ya.de",
        ];
        for page in cases {
            assert_eq!(check(page, SAVED), None, "{page}");
        }
        // Short saved names allow no typo: bing.com is not king.com.
        assert_eq!(check("https://king.com", &["https://bing.com"]), None);
        // No saved logins: nothing to imitate.
        assert_eq!(check("https://paypa1.com", &[]), None);
        // A path that only mentions a brand.
        assert_eq!(
            check_page(
                "https://news.example",
                "/2026/paypal-earnings",
                SAVED.iter().copied()
            )
            .unwrap(),
            None
        );
    }

    #[test]
    fn folding() {
        assert_eq!(fold("rnicrosoft"), fold("microsoft"));
        assert_eq!(fold("paypa1"), fold("paypal"));
        assert_eq!(fold("g00gle"), fold("google"));
        assert_eq!(fold("\u{0430}pple"), fold("apple"));
        assert_eq!(distance("paypal", "pyapal", 2), Some(1));
        assert_eq!(distance("abc", "xyzabc", 2), None);
    }

    #[test]
    fn reuse_compares_whole_passwords() {
        let r = Reuse::new("correct horse");
        assert!(r.matches("correct horse"));
        assert!(!r.matches("correct hors"));
        assert!(!r.matches("correct horse "));
        assert!(!r.matches(""));
        let page = Origin::parse("https://login.example.com").unwrap();
        assert!(same_site(&page, "https://www.example.com/x"));
        assert!(!same_site(&page, "https://example.net"));
        assert!(!same_site(&page, "not a url"));
        assert_eq!(
            site_name("https://www.paypal.com/x").as_deref(),
            Some("paypal.com")
        );
        assert_eq!(
            site_name("http://192.0.2.7:8080").as_deref(),
            Some("192.0.2.7")
        );
    }
}
