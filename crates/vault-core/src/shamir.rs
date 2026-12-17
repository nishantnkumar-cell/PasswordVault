//! Shamir secret sharing over GF(256) for split recovery
//! (docs/design/recovery-split.md sections 2.1, 3 and 4.1). Pure code: no
//! I/O. Randomness comes from [`SecureRandom`]; the recovery secret is 32
//! bytes, and a share is 56 bytes:
//!
//! ```text
//! off  size  field
//! 0    1     version = 0x01
//! 1    1     k            (2..=10)
//! 2    1     n            (k..=10)
//! 3    1     x            (1..=n), the share's evaluation point
//! 4    16    set_id       the split's Recovery slot id
//! 20   32    y            one GF(256) element per secret byte
//! 52   4     check        SHA-256("vault/share-check/v1" || bytes[0..52])[0..4]
//! ```
//!
//! GF(256) uses the AES polynomial `x^8 + x^4 + x^3 + x + 1` (0x11B). All
//! arithmetic is constant time: multiplication is the 8-round shift-and-add
//! loop with masks, inversion is `a^254` by a fixed square-and-multiply
//! chain, and no lookup table or branch is ever indexed by a secret byte.

use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::Error;
use crate::rng::{self, SecureRandom};

/// Bytes in an encoded share (recovery-split.md 2.1).
pub const SHARE_LEN: usize = 56;

/// The first byte of every encoded share: the format version.
const VERSION: u8 = 1;

/// The smallest useful `k`: `k = 1` is just giving out copies of the secret.
pub const MIN_K: u8 = 2;

/// The largest holder count.
pub const MAX_N: u8 = 10;

/// The prefix of a printed share, before the Crockford Base32 body.
pub const PRINTED_PREFIX: &str = "SVS1";

/// Base32 characters in a printed share (56 bytes = 448 bits, rounded up to
/// whole 5-bit characters), not counting the prefix or the group dashes.
pub const PRINTED_CHARS: usize = 90;

const GROUP: usize = 6;

const CHECK_LABEL: &[u8] = b"vault/share-check/v1";

/// Crockford Base32, the same alphabet and input rules as the recovery code
/// (format.md 7): no `I`, `L`, `O` or `U`; `I`/`L` read as 1, `O` as 0.
const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Multiply two GF(256) elements mod the AES polynomial 0x11B: the 8-round
/// shift-and-add loop, masked instead of branched, so the running time never
/// depends on the bytes.
fn mul(mut a: u8, mut b: u8) -> u8 {
    let mut r = 0u8;
    for _ in 0..8 {
        // 0xff when the low bit of `b` is set, else 0x00; no branch.
        let m = !((b & 1).wrapping_sub(1));
        r ^= a & m;
        // Multiply `a` by x, reducing mod 0x11B when the top bit carried.
        let carry = a >> 7;
        a = (a << 1) ^ carry.wrapping_mul(0x1b);
        b >>= 1;
    }
    r
}

/// The multiplicative inverse: `a^254` by a fixed square-and-multiply chain
/// (six square-and-multiply steps build `a^127`, then one more square gives
/// `a^254`), so the operation count never depends on `a`. `inv(0)` is 0 and
/// is never reached from [`combine`], which refuses duplicate `x`, so
/// `x_i ^ x_j` is never 0 there.
fn inv(a: u8) -> u8 {
    let mut r = a;
    for _ in 0..6 {
        r = mul(r, r);
        r = mul(r, a);
    }
    mul(r, r)
}

/// The 32-byte recovery secret (recovery-split.md 2.2): the secret of an
/// ordinary `Recovery` slot. Wiped on drop; deliberately not `Debug`, `Clone`
/// or `Serialize`.
pub struct Secret(Zeroizing<[u8; 32]>);

impl Secret {
    /// Wrap 32 bytes as a secret. The bytes move into wiped memory, so no
    /// plain copy is left behind.
    pub fn new(bytes: [u8; 32]) -> Self {
        Secret(Zeroizing::new(bytes))
    }

    /// A fresh secret from the crate's random source (recovery-split.md 2.2).
    pub fn random(rng: &mut dyn SecureRandom) -> Result<Self, Error> {
        Ok(Secret(rng::zarray::<32>(rng)?))
    }

    /// The secret's bytes. Copy them only into zeroized memory.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// A recovery share (recovery-split.md 2.1). The bytes include the public
/// metadata and `y`, which for `k >= 2` is uniform noise independent of the
/// secret; they are wiped on drop anyway, because a `k = 1` split would
/// otherwise leave the secret in plain memory.
#[derive(Clone, PartialEq, Eq)]
pub struct Share(Zeroizing<[u8; SHARE_LEN]>);

/// `y` is left out: `k` shares rebuild the vault, so none belongs in a log.
impl core::fmt::Debug for Share {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Share")
            .field("k", &self.k())
            .field("n", &self.n())
            .field("x", &self.x())
            .finish_non_exhaustive()
    }
}

impl Share {
    /// How many shares rebuild the secret.
    pub fn k(&self) -> u8 {
        self.0[1]
    }

    /// How many shares were made.
    pub fn n(&self) -> u8 {
        self.0[2]
    }

    /// This share's evaluation point, `1..=n`.
    pub fn x(&self) -> u8 {
        self.0[3]
    }

    /// The split's Recovery slot id this share belongs to.
    pub fn set_id(&self) -> &[u8; 16] {
        self.0[4..20].try_into().expect("16 bytes")
    }

    /// This share's value: one GF(256) element per secret byte.
    pub fn y(&self) -> &[u8; 32] {
        self.0[20..52].try_into().expect("32 bytes")
    }

    /// The encoded share, 56 bytes.
    pub fn as_bytes(&self) -> &[u8; SHARE_LEN] {
        &self.0
    }

    /// Parse an encoded share: the length, version, `k`/`n`/`x` ranges and
    /// the checksum must all hold (recovery-split.md 4.2 step 3).
    pub fn from_bytes(bytes: &[u8]) -> Result<Share, Error> {
        if bytes.len() != SHARE_LEN {
            return Err(Error::BadShare);
        }
        let share = Share(Zeroizing::new(bytes.try_into().expect("SHARE_LEN bytes")));
        share.check_ranges()?;
        if checksum(&share.0) != share.0[52..] {
            return Err(Error::BadShare);
        }
        Ok(share)
    }

    /// The printed form (recovery-split.md 2.1): `SVS1-` followed by Crockford
    /// Base32 of the 56 bytes in groups of six. Paper also carries a QR code
    /// of the same text and the non-secret human facts.
    pub fn printed(&self) -> Zeroizing<String> {
        let mut out = Zeroizing::new(String::with_capacity(
            PRINTED_PREFIX.len() + 1 + PRINTED_CHARS + PRINTED_CHARS / GROUP,
        ));
        out.push_str(PRINTED_PREFIX);
        out.push('-');
        let (mut acc, mut bits, mut n) = (0u16, 0u32, 0usize);
        for &b in self.0.iter() {
            acc = (acc << 8) | u16::from(b);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                if n > 0 && n % GROUP == 0 {
                    out.push('-');
                }
                out.push(ALPHABET[((acc >> bits) & 31) as usize] as char);
                n += 1;
            }
            acc &= (1 << bits) - 1;
        }
        if bits > 0 {
            out.push(ALPHABET[((acc << (5 - bits)) & 31) as usize] as char);
        }
        acc.zeroize();
        out
    }

    /// Parse a printed share: case-insensitive, hyphens and spaces ignored,
    /// `I`/`L` read as 1 and `O` as 0 (the recovery code's input rules), the
    /// `SVS1` prefix required, and the checksum verified.
    pub fn parse_printed(input: &str) -> Result<Share, Error> {
        // Wiped on drop, and sized so it never reallocates and leaves a copy.
        let mut chars = Zeroizing::new(Vec::with_capacity(input.len()));
        for c in input.chars() {
            if c == '-' || c.is_whitespace() {
                continue;
            }
            chars.push(match c.to_ascii_uppercase() {
                'I' | 'L' => '1',
                'O' => '0',
                c => c,
            });
        }
        if chars.len() < PRINTED_PREFIX.len()
            || chars[..PRINTED_PREFIX.len()].iter().collect::<String>() != PRINTED_PREFIX
        {
            return Err(Error::BadShare);
        }
        let body = &chars[PRINTED_PREFIX.len()..];
        if body.len() != PRINTED_CHARS {
            return Err(Error::BadShare);
        }
        let mut raw = Zeroizing::new([0u8; SHARE_LEN]);
        let (mut acc, mut bits, mut i) = (0u16, 0u32, 0usize);
        for c in body {
            let v = value(*c).ok_or(Error::BadShare)?;
            acc = (acc << 5) | v;
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                raw[i] = (acc >> bits) as u8;
                i += 1;
                acc &= (1 << bits) - 1;
            }
        }
        // 90 characters carry 450 bits; the last 2 must be zero padding.
        if i != SHARE_LEN || acc != 0 {
            return Err(Error::BadShare);
        }
        acc.zeroize();
        Share::from_bytes(&raw[..])
    }

    fn check_ranges(&self) -> Result<(), Error> {
        let (k, n, x) = (self.0[1], self.0[2], self.0[3]);
        if self.0[0] != VERSION
            || !(MIN_K..=MAX_N).contains(&k)
            || !(k..=MAX_N).contains(&n)
            || x == 0
            || x > n
        {
            return Err(Error::BadShare);
        }
        Ok(())
    }
}

/// Split `secret` into `n` shares, any `k` of which rebuild it
/// (recovery-split.md 4.1 steps 2 to 4). A random degree `k - 1` polynomial
/// per secret byte, coefficients from `rng`; the coefficients are zeroized
/// when the split returns.
pub fn split(
    secret: &Secret,
    k: u8,
    n: u8,
    set_id: [u8; 16],
    rng: &mut dyn SecureRandom,
) -> Result<Vec<Share>, Error> {
    if !(MIN_K..=MAX_N).contains(&k) || !(k..=MAX_N).contains(&n) {
        return Err(Error::BadSplit);
    }
    // a_1..a_{k-1} per secret byte, in wiped memory.
    let mut coeffs = Vec::with_capacity(32);
    for _ in 0..32 {
        let mut c = Zeroizing::new([0u8; (MAX_N - 1) as usize]);
        rng.fill(&mut c[..(k - 1) as usize])?;
        coeffs.push(c);
    }
    let mut shares = Vec::with_capacity(n as usize);
    for i in 0..n {
        let x = i + 1;
        let mut bytes = [0u8; SHARE_LEN];
        bytes[0] = VERSION;
        bytes[1] = k;
        bytes[2] = n;
        bytes[3] = x;
        bytes[4..20].copy_from_slice(&set_id);
        for (j, y) in bytes[20..52].iter_mut().enumerate() {
            // Horner: y = s_j + a_1 x + ... + a_{k-1} x^{k-1}, in GF(256).
            let mut v = coeffs[j][(k - 1) as usize - 1];
            for t in (0..(k - 1) as usize - 1).rev() {
                v = mul(v, x) ^ coeffs[j][t];
            }
            *y = mul(v, x) ^ secret.as_bytes()[j];
        }
        let check = checksum(&bytes);
        bytes[52..].copy_from_slice(&check);
        shares.push(Share(Zeroizing::new(bytes)));
    }
    Ok(shares)
}

/// Rebuild the secret from at least `k` shares of one split: Lagrange
/// interpolation at `x = 0` (recovery-split.md 3). Refuses fewer than `k`
/// shares, duplicate `x`, and shares of different `k`, `n` or `set_id`.
pub fn combine(shares: &[Share]) -> Result<Zeroizing<[u8; 32]>, Error> {
    let Some(first) = shares.first() else {
        return Err(Error::TooFewShares);
    };
    if shares.len() < first.k() as usize {
        return Err(Error::TooFewShares);
    }
    for s in shares.iter().skip(1) {
        if s.k() != first.k() || s.n() != first.n() || s.set_id() != first.set_id() {
            return Err(Error::ShareConflict);
        }
    }
    let xs: Vec<u8> = shares.iter().map(|s| s.x()).collect();
    for i in 0..xs.len() {
        for j in i + 1..xs.len() {
            if xs[i] == xs[j] {
                return Err(Error::ShareConflict);
            }
        }
    }
    Ok(interpolate(shares, &xs))
}

/// Lagrange interpolation at `x = 0` over any non-empty set of shares of one
/// split with distinct `x`. With fewer than `k` shares this still returns the
/// secret a degree-`t - 1` polynomial through those points would give, which
/// is why `(k - 1)`-subsets land somewhere else (recovery-split.md 9).
fn interpolate(shares: &[Share], xs: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    for (i, s) in shares.iter().enumerate() {
        let xi = xs[i];
        // lambda_i = prod_{m != i} x_m / (x_i ^ x_m); x_i ^ x_m is never 0
        // because the x values are distinct.
        let (mut num, mut den) = (1u8, 1u8);
        for (j, &xj) in xs.iter().enumerate() {
            if i == j {
                continue;
            }
            num = mul(num, xj);
            den = mul(den, xi ^ xj);
        }
        let lambda = mul(num, inv(den));
        for (b, o) in out.iter_mut().enumerate() {
            *o ^= mul(s.y()[b], lambda);
        }
    }
    out
}

fn checksum(bytes: &[u8; SHARE_LEN]) -> [u8; 4] {
    let d = Sha256::new()
        .chain_update(CHECK_LABEL)
        .chain_update(&bytes[..52])
        .finalize();
    [d[0], d[1], d[2], d[3]]
}

fn value(c: char) -> Option<u16> {
    ALPHABET
        .iter()
        .position(|&a| a as char == c)
        .map(|p| p as u16)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::TestRng;
    use proptest::prelude::*;

    /// An independent GF(256) reference: carryless product in 16 bits, then
    /// reduced mod 0x11B one bit at a time. Written differently from `mul`
    /// on purpose, so a shared bug cannot hide.
    fn ref_mul(a: u8, b: u8) -> u8 {
        let mut p = 0u16;
        for i in 0..8 {
            if (b >> i) & 1 != 0 {
                p ^= (a as u16) << i;
            }
        }
        for i in (8..16).rev() {
            if (p >> i) & 1 != 0 {
                p ^= 0x11b << (i - 8);
            }
        }
        p as u8
    }

    #[test]
    fn mul_matches_the_reference_for_every_pair() {
        for a in 0..=u8::MAX {
            for b in 0..=u8::MAX {
                assert_eq!(mul(a, b), ref_mul(a, b), "mul({a:#04x}, {b:#04x})");
            }
        }
    }

    #[test]
    fn inverse_cancels_for_every_nonzero_element() {
        for a in 1..=u8::MAX {
            assert_eq!(mul(a, inv(a)), 1, "inv({a:#04x})");
        }
    }

    /// The design's known-answer vector (recovery-split.md 9): secret
    /// `00..1f`, one coefficient per byte, `a_j = 0xa0 + j`, `k = 2`, `n = 3`.
    const SET_ID: [u8; 16] = [
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee,
        0xff,
    ];

    fn design_secret() -> Secret {
        Secret::new(core::array::from_fn(|i| i as u8))
    }

    /// Feeds out `0xa0, 0xa1, ...` in order: for `k = 2` that is one
    /// coefficient `0xa0 + j` per secret byte, exactly the design's vector.
    struct SeqRng {
        bytes: Vec<u8>,
        pos: usize,
    }

    impl SeqRng {
        fn coeffs() -> Self {
            SeqRng {
                bytes: (0xa0u8..=0xbf).collect(),
                pos: 0,
            }
        }
    }

    impl SecureRandom for SeqRng {
        fn fill(&mut self, buf: &mut [u8]) -> Result<(), Error> {
            for b in buf {
                *b = self.bytes[self.pos];
                self.pos += 1;
            }
            Ok(())
        }
    }

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    fn share_bytes(x: u8, y: &str, check: &str) -> Vec<u8> {
        let mut v = vec![1u8, 2, 3, x];
        v.extend_from_slice(&SET_ID);
        v.extend_from_slice(&hex(y));
        v.extend_from_slice(&hex(check));
        v
    }

    #[test]
    fn known_answer_vector() {
        // The design's GF(256) facts.
        assert_eq!(mul(0x53, 0xca), 0x01);
        assert_eq!(inv(0x53), 0xca);

        let shares = split(&design_secret(), 2, 3, SET_ID, &mut SeqRng::coeffs()).unwrap();
        assert_eq!(shares.len(), 3);

        // Pinned bytes from the design, checksums included: parsing each one
        // re-verifies the checksum against the independent implementation.
        let expected = [
            share_bytes(1, "a0".repeat(32).as_str(), "0fbb2cc4"),
            share_bytes(
                2,
                "5b585d5e57545152434045464f4c494a6b686d6e67646162737075767f7c797a",
                "b0c9a5fb",
            ),
            share_bytes(
                3,
                "fbf9fffdf3f1f7f5ebe9efede3e1e7e5dbd9dfddd3d1d7d5cbc9cfcdc3c1c7c5",
                "7d36fe58",
            ),
        ];
        for (s, e) in shares.iter().zip(&expected) {
            assert_eq!(s.as_bytes(), e.as_slice());
            assert_eq!(Share::from_bytes(e).unwrap(), *s);
        }

        // The printed form of share x = 1.
        assert_eq!(
            shares[0].printed().as_str(),
            "SVS1-041060-8024H3-6H2NCS-VRH6DA-QF6DVV-QZM2GA-1850M2-GA1850-M2GA18-50M2GA-1850M2-GA1850-M2GA18-50M2G0-ZESCRG"
        );

        // Any two of the three combine to the secret.
        let secret: Vec<u8> = (0..32u8).collect();
        for (i, j) in [(0, 1), (0, 2), (1, 2)] {
            assert_eq!(
                combine(&[shares[i].clone(), shares[j].clone()])
                    .unwrap()
                    .as_slice(),
                secret.as_slice()
            );
        }
    }

    // Every `k`-subset of shares from a real split rebuilds the secret;
    // every `(k - 1)`-subset interpolates to something else.
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(60))]
        #[test]
        fn subsets_combine(
            k in 2u8..=5,
            n in 0u8..=8,
            secret in any::<[u8; 32]>(),
            set_id in any::<[u8; 16]>(),
            seed in any::<u64>(),
        ) {
            let n = n.max(k);
            let secret = Secret::new(secret);
            let shares = split(&secret, k, n, set_id, &mut TestRng(seed)).unwrap();
            // All 2^n masks, grouped by size: every k-subset gives the secret.
            for mask in 0u16..(1 << n as u32) {
                let pick: Vec<u32> = (0..n as u32)
                    .filter(|b| mask & (1 << b) != 0)
                    .collect();
                let chosen: Vec<Share> = pick.iter().map(|&i| shares[i as usize].clone()).collect();
                if pick.len() == k as usize {
                    let got = combine(&chosen).unwrap();
                    prop_assert_eq!(got.as_slice(), secret.as_bytes(), "k-subset {}", mask);
                } else if !pick.is_empty() && pick.len() < k as usize {
                    let xs: Vec<u8> = chosen.iter().map(|s| s.x()).collect();
                    let got = interpolate(&chosen, &xs);
                    prop_assert_ne!(
                        got.as_slice(),
                        secret.as_bytes(),
                        "(k-1)-subset {}",
                        mask
                    );
                }
            }
        }
    }

    /// Statistical secrecy (recovery-split.md 9): for `k = 2`, one share's
    /// `y` bytes over 100 000 splits of two fixed different secrets are
    /// uniform, which a coefficient bug (say, reusing one coefficient for
    /// all bytes in a way that tracks the secret) would break.
    ///
    /// The RNG is splitmix64, not [`TestRng`]: TestRng hashes a counter and
    /// each split consumes a window of consecutive counters, so its bytes
    /// are sampled with weights 1..32 and the chi-squared statistic is
    /// inflated ~30x even for a perfect scheme. Splitmix64 mixes every
    /// byte, so the 3.2 million samples are independent and uniform.
    #[test]
    fn statistical_secrecy() {
        struct SplitRng(u64);
        impl SecureRandom for SplitRng {
            fn fill(&mut self, buf: &mut [u8]) -> Result<(), Error> {
                for b in buf {
                    self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
                    let mut z = self.0;
                    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
                    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
                    *b = (z ^ (z >> 31)) as u8;
                }
                Ok(())
            }
        }
        let a = Secret::new([0u8; 32]);
        let b = Secret::new([1u8; 32]);
        let set_id = [0x42; 16];
        let mut counts = [0u32; 256];
        for seed in 0..100_000u64 {
            let secret = if seed % 2 == 0 { &a } else { &b };
            let shares = split(
                secret,
                2,
                2,
                set_id,
                &mut SplitRng(seed.wrapping_mul(0x2545_F491_4F6C_DD1D)),
            )
            .unwrap();
            for &y in shares[0].y() {
                counts[y as usize] += 1;
            }
        }
        let total: u64 = counts.iter().map(|&c| c as u64).sum();
        assert_eq!(total, 100_000 * 32);
        let expected = total as f64 / 256.0;
        let chi2: f64 = counts
            .iter()
            .map(|&c| {
                let d = c as f64 - expected;
                d * d / expected
            })
            .sum();
        // 255 degrees of freedom: the statistic sits near 255 with a
        // standard deviation near 23. 400 is far above any plausible draw
        // and still orders of magnitude below what a broken coefficient
        // scheme produces.
        assert!(chi2 < 400.0, "chi-squared {chi2}");
    }

    #[test]
    fn checksum_catches_every_single_character_change() {
        let secret = Secret::new(core::array::from_fn(|i| i as u8));
        let shares = split(&secret, 3, 4, SET_ID, &mut TestRng(9)).unwrap();
        let printed = shares[0].printed();
        let all: Vec<char> = printed
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .collect();
        let body: Vec<char> = all[PRINTED_PREFIX.len()..].to_vec();
        assert_eq!(body.len(), PRINTED_CHARS);
        for pos in 0..PRINTED_CHARS {
            for &alt in ALPHABET {
                let alt = alt as char;
                if alt == body[pos] {
                    continue;
                }
                let mut out = String::new();
                out.push_str(PRINTED_PREFIX);
                for (i, c) in body.iter().enumerate() {
                    if i > 0 && i % GROUP == 0 {
                        out.push('-');
                    }
                    out.push(if i == pos { alt } else { *c });
                }
                assert!(
                    Share::parse_printed(&out).is_err(),
                    "change at {pos} to {alt} was not caught"
                );
            }
        }
    }

    #[test]
    fn printed_input_rules_match_the_recovery_code() {
        let secret = Secret::new(core::array::from_fn(|i| i as u8));
        let shares = split(&secret, 2, 3, SET_ID, &mut TestRng(5)).unwrap();
        let printed = shares[0].printed();
        let share = shares[0].clone();
        // Case, hyphens and spaces are free; I/L read as 1, O as 0.
        let ambiguous: String = printed
            .chars()
            .map(|c| match c {
                '1' => 'I',
                '0' => 'O',
                c => c,
            })
            .collect();
        for input in [
            printed.to_string(),
            printed.to_lowercase(),
            printed.replace('-', ""),
            format!("  {}  \n", printed.replace('-', " ")),
            ambiguous.to_lowercase(),
            ambiguous.replace('-', " - "),
        ] {
            assert_eq!(Share::parse_printed(&input).unwrap(), share);
        }
        // Missing or wrong prefix, wrong length, unknown character, and a
        // last character whose two padding bits are not zero are refused.
        let bodyless = printed[PRINTED_PREFIX.len() + 1..].replace('-', "");
        assert!(Share::parse_printed(&bodyless).is_err());
        assert!(Share::parse_printed(&format!("SVX1-{bodyless}")).is_err());
        assert!(Share::parse_printed(&format!("SVS1-{}", &bodyless[..89])).is_err());
        assert!(Share::parse_printed(&format!("SVS1-{}x", &bodyless[..89])).is_err());
        // A last character whose two padding bits are not zero is refused:
        // '1' = 00001 and '2' = 00010 both end in a nonzero padding.
        let mut bad_padding = bodyless.clone();
        let last = bad_padding.pop().unwrap();
        let alt = if last == '1' { '2' } else { '1' };
        assert!(Share::parse_printed(&format!("SVS1-{bad_padding}{alt}")).is_err());
    }

    #[test]
    fn damaged_and_out_of_range_shares_are_refused() {
        let secret = Secret::new(core::array::from_fn(|i| i as u8));
        let shares = split(&secret, 2, 3, SET_ID, &mut TestRng(11)).unwrap();
        let good = shares[0].as_bytes().to_vec();
        assert!(Share::from_bytes(&good).is_ok());
        // Any single damaged byte fails the checksum (or a range check).
        for pos in 0..SHARE_LEN {
            let mut bad = good.clone();
            bad[pos] ^= 0x01;
            assert!(Share::from_bytes(&bad).is_err(), "byte {pos}");
        }
        assert!(Share::from_bytes(&good[..55]).is_err());
        let mut long = good.clone();
        long.push(0);
        assert!(Share::from_bytes(&long).is_err());
        // Version, k, n and x ranges.
        let mutate = |f: fn(&mut [u8])| {
            let mut b = good.clone();
            f(&mut b);
            // Recompute the checksum so only the range check can fail.
            let check = checksum(&b[..SHARE_LEN].try_into().unwrap());
            b[52..].copy_from_slice(&check);
            b
        };
        assert!(Share::from_bytes(&mutate(|b| b[0] = 2)).is_err());
        assert!(Share::from_bytes(&mutate(|b| b[1] = 1)).is_err()); // k < 2
        assert!(Share::from_bytes(&mutate(|b| b[1] = 11)).is_err()); // k > 10
        assert!(Share::from_bytes(&mutate(|b| b[2] = 1)).is_err()); // n < k
        assert!(Share::from_bytes(&mutate(|b| b[2] = 11)).is_err()); // n > 10
        assert!(Share::from_bytes(&mutate(|b| b[3] = 0)).is_err()); // x = 0
        assert!(Share::from_bytes(&mutate(|b| b[3] = 4)).is_err()); // x > n
    }

    #[test]
    fn split_refuses_out_of_range_parameters() {
        let secret = Secret::new([0u8; 32]);
        for (k, n) in [(0, 3), (1, 3), (2, 1), (3, 2), (10, 11), (11, 11)] {
            assert_eq!(
                split(&secret, k, n, SET_ID, &mut TestRng(1)).err(),
                Some(Error::BadSplit),
                "k = {k}, n = {n}"
            );
        }
        // The corners are fine.
        assert!(split(&secret, 2, 2, SET_ID, &mut TestRng(1)).is_ok());
        assert!(split(&secret, 10, 10, SET_ID, &mut TestRng(1)).is_ok());
    }

    #[test]
    fn combine_refuses_too_few_duplicate_and_mixed_shares() {
        let secret = Secret::new(core::array::from_fn(|i| i as u8));
        let shares = split(&secret, 3, 5, SET_ID, &mut TestRng(13)).unwrap();
        // Too few.
        assert_eq!(combine(&[]).err(), Some(Error::TooFewShares));
        assert_eq!(combine(&shares[..2]).err(), Some(Error::TooFewShares));
        // Exactly k works, and so do more.
        assert_eq!(combine(&shares[..3]).unwrap().as_slice(), secret.as_bytes());
        assert_eq!(combine(&shares).unwrap().as_slice(), secret.as_bytes());
        // Duplicate x: the same share twice.
        let dup = [shares[0].clone(), shares[0].clone(), shares[1].clone()];
        assert_eq!(combine(&dup).err(), Some(Error::ShareConflict));
        // Mixed set_id.
        let other = split(&secret, 3, 5, [0xee; 16], &mut TestRng(13)).unwrap();
        let mixed = [shares[0].clone(), shares[1].clone(), other[2].clone()];
        assert_eq!(combine(&mixed).err(), Some(Error::ShareConflict));
        // Mixed k and n: a 2-of-2 set and a 3-of-3 set cannot combine.
        let a = split(&secret, 2, 2, SET_ID, &mut TestRng(13)).unwrap();
        let b = split(&secret, 3, 3, SET_ID, &mut TestRng(13)).unwrap();
        let mixed_kn = [a[0].clone(), b[0].clone(), b[1].clone()];
        assert_eq!(combine(&mixed_kn).err(), Some(Error::ShareConflict));
    }

    #[test]
    fn secret_round_trips() {
        let secret = Secret::random(&mut TestRng(17)).unwrap();
        let shares = split(&secret, 2, 3, SET_ID, &mut TestRng(17)).unwrap();
        assert_eq!(combine(&shares[..2]).unwrap().as_slice(), secret.as_bytes());
        // Printed form round-trips through the parser for every share.
        for s in &shares {
            assert_eq!(Share::parse_printed(&s.printed()).unwrap(), *s);
        }
    }
}
