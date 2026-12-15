//! Recovery code encoding (section 7).

use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::Error;
use crate::secret::Key;

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const RAW_LEN: usize = 36;
const CHARS: usize = 58; // ceil(36 * 8 / 5)
const GROUP: usize = 6;

/// Characters in a recovery code, not counting the dashes.
pub const RECOVERY_CODE_CHARS: usize = CHARS;

/// How many characters of a recovery code `input` holds so far: letters and
/// digits, whatever separates them.
pub fn recovery_chars(input: &str) -> usize {
    input.chars().filter(char::is_ascii_alphanumeric).count()
}

/// Puts a code being typed or pasted into its display form: capitals, a dash
/// after every six characters, everything else (spaces, line breaks, other
/// kinds of dash) dropped. `cursor` is a character position in `input`; the
/// second result is where the cursor belongs in the new text. `added` says
/// the last edit added characters, so a finished group gets its dash at once.
/// This only tidies the text: unlocking still checks it.
pub fn group_recovery_input(input: &str, cursor: usize, added: bool) -> (Zeroizing<String>, usize) {
    let mut out = Zeroizing::new(String::with_capacity(input.len() + input.len() / GROUP + 1));
    let mut n = 0;
    for c in input.chars().filter(char::is_ascii_alphanumeric) {
        if n > 0 && n % GROUP == 0 {
            out.push('-');
        }
        out.push(c.to_ascii_uppercase());
        n += 1;
    }
    // A dash the user typed, or already has, stays at the end; one that was
    // just deleted does not come back.
    let ends_apart = |c: Option<char>| c.is_some_and(|c| !c.is_ascii_alphanumeric());
    if n > 0 && n % GROUP == 0 && n < CHARS && (added || ends_apart(input.chars().last())) {
        out.push('-');
    }
    let (mut before, mut after_gap) = (0, false);
    for c in input.chars().take(cursor) {
        after_gap = !c.is_ascii_alphanumeric();
        before += usize::from(!after_gap);
    }
    let mut at = match before {
        0 => 0,
        k => k + (k - 1) / GROUP,
    };
    if before > 0 && (added || after_gap) && out.as_bytes().get(at) == Some(&b'-') {
        at += 1;
    }
    (out, at)
}

/// A recovery code as shown to the user once at enrollment. Zeroized on drop.
pub struct RecoveryCode(Zeroizing<String>);

impl RecoveryCode {
    /// The code in display form: Crockford Base32 in groups of six.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// [`RecoveryCode::encode`] with a prefix shown before the code (the
    /// travel recovery code is shown as `T-...`).
    pub(crate) fn encode_prefixed(prefix: &str, secret: &Key) -> RecoveryCode {
        let code = RecoveryCode::encode(secret);
        let mut out = Zeroizing::new(String::with_capacity(prefix.len() + code.0.len()));
        out.push_str(prefix);
        out.push_str(&code.0);
        RecoveryCode(out)
    }

    pub(crate) fn encode(secret: &Key) -> RecoveryCode {
        let mut raw = Zeroizing::new([0u8; RAW_LEN]);
        raw[..32].copy_from_slice(secret.as_bytes());
        raw[32..].copy_from_slice(&checksum(secret.as_bytes()));

        let mut out = Zeroizing::new(String::with_capacity(CHARS + CHARS / GROUP));
        let (mut acc, mut bits, mut n) = (0u16, 0u32, 0usize);
        let mut push = |v: u16, out: &mut String| {
            if n > 0 && n % GROUP == 0 {
                out.push('-');
            }
            out.push(ALPHABET[v as usize] as char);
            n += 1;
        };
        for &b in raw.iter() {
            acc = (acc << 8) | u16::from(b);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                push((acc >> bits) & 31, &mut out);
            }
            acc &= (1 << bits) - 1;
        }
        if bits > 0 {
            push((acc << (5 - bits)) & 31, &mut out);
        }
        acc.zeroize();
        RecoveryCode(out)
    }

    /// Parse user input: case-insensitive, ignores hyphens and spaces, accepts
    /// Crockford's `I`/`L` for 1 and `O` for 0. Verifies the checksum.
    pub(crate) fn decode(input: &str) -> Result<Key, Error> {
        let mut raw = Zeroizing::new([0u8; RAW_LEN]);
        let (mut acc, mut bits, mut i, mut chars) = (0u16, 0u32, 0usize, 0usize);
        for c in input.chars() {
            if c == '-' || c.is_whitespace() {
                continue;
            }
            let v = value(c).ok_or(Error::BadRecoveryCode)?;
            chars += 1;
            if chars > CHARS {
                return Err(Error::BadRecoveryCode);
            }
            acc = (acc << 5) | v;
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                raw[i] = (acc >> bits) as u8;
                i += 1;
                acc &= (1 << bits) - 1;
            }
        }
        // 58 characters carry 290 bits; the last 2 must be zero padding.
        let ok = chars == CHARS && i == RAW_LEN && acc == 0;
        acc.zeroize();
        if !ok {
            return Err(Error::BadRecoveryCode);
        }
        let mut secret = [0u8; 32];
        secret.copy_from_slice(&raw[..32]);
        if checksum(&secret) != raw[32..] {
            secret.zeroize();
            return Err(Error::BadRecoveryCode);
        }
        Ok(Key::from_bytes(secret))
    }
}

fn checksum(secret: &[u8; 32]) -> [u8; 4] {
    let d = Sha256::new()
        .chain_update(b"vault/recovery-check/v1")
        .chain_update(secret)
        .finalize();
    [d[0], d[1], d[2], d[3]]
}

fn value(c: char) -> Option<u16> {
    let c = match c.to_ascii_uppercase() {
        'I' | 'L' => '1',
        'O' => '0',
        c => c,
    };
    ALPHABET
        .iter()
        .position(|&a| a as char == c)
        .map(|p| p as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Type `text` one character at a time, as a person would.
    fn typed(text: &str) -> (String, usize) {
        let (mut s, mut at) = (String::new(), 0);
        for c in text.chars() {
            let mut next: Vec<char> = s.chars().collect();
            next.insert(at, c);
            let next: String = next.into_iter().collect();
            let added = recovery_chars(&next) > recovery_chars(&s);
            let (out, pos) = group_recovery_input(&next, at + 1, added);
            (s, at) = (out.to_string(), pos);
        }
        (s, at)
    }

    #[test]
    fn dashes_appear_while_typing() {
        assert_eq!(typed("abcde"), ("ABCDE".into(), 5));
        assert_eq!(typed("abcdef"), ("ABCDEF-".into(), 7));
        assert_eq!(typed("abcdefg"), ("ABCDEF-G".into(), 8));
        // Typing the dash too gives one dash, not two.
        assert_eq!(typed("abcdef-g"), ("ABCDEF-G".into(), 8));
        assert_eq!(typed("abcdef g"), ("ABCDEF-G".into(), 8));
    }

    #[test]
    fn a_deleted_dash_stays_deleted() {
        // Backspace after "ABCDEF-G" removes the G, then the dash, then F.
        let back = |s: &str| {
            let cut = &s[..s.len() - 1];
            let (out, at) = group_recovery_input(cut, cut.len(), false);
            assert_eq!(at, out.len());
            out.to_string()
        };
        assert_eq!(back("ABCDEF-G"), "ABCDEF-");
        assert_eq!(back("ABCDEF-"), "ABCDEF");
        assert_eq!(back("ABCDEF"), "ABCDE");
    }

    #[test]
    fn typing_in_the_middle_keeps_the_place() {
        // "X" typed after "AB" pushes F into the next group.
        let (out, at) = group_recovery_input("ABXCDEF-GH", 3, true);
        assert_eq!((out.as_str(), at), ("ABXCDE-FGH", 3));
    }

    #[test]
    fn a_pasted_code_ends_up_as_it_was_shown() {
        let code = RecoveryCode::encode(&Key::from_bytes([7; 32]));
        let shown = code.as_str();
        for pasted in [
            shown.to_owned(),
            shown.replace('-', "").to_lowercase(),
            format!("  {}\n", shown.replace('-', " \u{2013} ")),
            shown.replace('-', "-\n"),
        ] {
            let end = pasted.chars().count();
            let (out, at) = group_recovery_input(&pasted, end, true);
            assert_eq!(out.as_str(), shown);
            assert_eq!(at, shown.len());
            assert_eq!(recovery_chars(&out), RECOVERY_CODE_CHARS);
        }
    }
}
