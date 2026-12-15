//! Sites that offer one-time codes (docs/design/vault-health.md 3.3). The list
//! is built into the app (`data/twofa.bin`, one registrable domain per line,
//! sorted) and matched on the registrable domain of a login's addresses. It
//! comes from the 2factorauth data behind 2fa.directory (MIT licence);
//! `contrib/release/twofa.py` regenerates it at release time.

use crate::origin::Origin;

const LIST: &str = include_str!("../data/twofa.bin");

/// Whether the registrable domain of `url` is in the list. IP addresses and
/// addresses that are not web addresses never match.
pub fn supports_totp(url: &str) -> bool {
    Origin::parse(url)
        .and_then(|o| o.registrable_domain().map(listed))
        .unwrap_or(false)
}

fn listed(domain: &str) -> bool {
    let lines: Vec<&str> = LIST.lines().collect();
    lines.binary_search(&domain).is_ok()
}

/// The link that opens a site's change-password page in the browser:
/// `https://<host>/.well-known/change-password`. The person's browser opens
/// it; the app never fetches it (probing would tell the site which accounts
/// the vault holds).
pub fn change_password_url(url: &str) -> Option<String> {
    let o = Origin::parse(url)?;
    let port = match (o.scheme.as_str(), o.port) {
        ("https", 443) => String::new(),
        (_, p) => format!(":{p}"),
    };
    Some(format!(
        "https://{}{port}/.well-known/change-password",
        o.host
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_is_sorted_and_unique() {
        let v: Vec<&str> = LIST.lines().collect();
        assert!(!v.is_empty());
        assert!(v.windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn matches_registrable_domain() {
        assert!(supports_totp("https://github.com/login"));
        assert!(supports_totp("https://gist.login.github.com:8443/x"));
        assert!(supports_totp("https://www.amazon.co.uk/"));
        assert!(!supports_totp("https://github.com.evil.example/"));
        assert!(!supports_totp("https://co.uk/"));
        assert!(!supports_totp("https://192.0.2.1/"));
        assert!(!supports_totp("not a url"));
    }

    #[test]
    fn change_password_link() {
        assert_eq!(
            change_password_url("https://Example.com/a?b=c").as_deref(),
            Some("https://example.com/.well-known/change-password")
        );
        assert_eq!(
            change_password_url("https://example.com:8443/x").as_deref(),
            Some("https://example.com:8443/.well-known/change-password")
        );
        assert_eq!(change_password_url("ftp://example.com"), None);
    }
}
