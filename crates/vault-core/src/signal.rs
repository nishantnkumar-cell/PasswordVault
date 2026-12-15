//! Signals (docs/design/panic-lock.md 3.1, design README B4): small signed
//! messages that reach devices even while they are locked. Panic lock is
//! kind 1 (standby key), travel restore kind 2 and revocation notice kind 3
//! (device key). Nothing in a signal is secret; integrity comes from the
//! ML-DSA-65 + Ed25519 signature, both halves required.
//!
//! ```text
//! off   size   field
//! 0     8      magic "VSIGNAL\x01"
//! 8     16     vault_id
//! 24    8      issuer device_id (u64 LE)
//! 32    8      counter (u64 LE), per (issuer, key, key_epoch, kind)
//! 40    8      issued_at (u64 LE, Unix seconds, issuer's clock)
//! 48    1      kind
//! 49    1      key: 1 = standby key, 2 = device key
//! 50    4      key_epoch (u32 LE)
//! 54    2      body_len (u16 LE), <= 4096
//! 56    n      body
//! 56+n  3373   hybrid signature over bytes[0 .. 56+n], context secret-vault/signal/v1
//! ```

use crate::Error;
use crate::device::{DeviceKey, DevicePublic, StandbyKey, StandbyPublic};
use crate::identity::{SIGNATURE_LEN, SignContext};

const MAGIC: &[u8; 8] = b"VSIGNAL\x01";
const HEAD: usize = 56;
/// Largest body a signal may carry.
pub const MAX_BODY: usize = 4096;
/// How far a series' counter may move in one accepted signal (3.1).
pub const MAX_JUMP: u64 = 1024;
/// Most devices a panic may list (scope 3).
pub const MAX_LISTED: usize = 32;

/// What a signal asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Kind {
    /// Lock now (standby key).
    Panic = 1,
    /// A travel collection is restored to a device (device key).
    TravelRestore = 2,
    /// Advisory: a device was revoked, sync now (device key).
    RevocationNotice = 3,
}

/// Which of the issuer's keys signed.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum KeyUsed {
    /// The standby key (usable while locked).
    Standby = 1,
    /// The device key (only while unlocked).
    Device = 2,
}

impl Kind {
    fn from_u8(b: u8) -> Result<Kind, Error> {
        Ok(match b {
            1 => Kind::Panic,
            2 => Kind::TravelRestore,
            3 => Kind::RevocationNotice,
            _ => return Err(Error::Unsupported),
        })
    }

    /// The only key that may sign this kind: a standby key, which sits on
    /// disk without the vault key, can only ever lock things.
    pub fn key(self) -> KeyUsed {
        match self {
            Kind::Panic => KeyUsed::Standby,
            Kind::TravelRestore | Kind::RevocationNotice => KeyUsed::Device,
        }
    }
}

/// A signal's fields (everything but the signature).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signal {
    /// The vault this signal is for.
    pub vault_id: [u8; 16],
    /// The device that sent it.
    pub issuer: u64,
    /// Strictly increasing per series (issuer, key, key_epoch, kind).
    pub counter: u64,
    /// Issuer's clock; shown, never trusted.
    pub issued_at: u64,
    /// What it asks for.
    pub kind: Kind,
    /// The issuer's registry key epoch.
    pub key_epoch: u32, // at most registry::MAX_KEY_EPOCH, so the two agree
    /// Kind-specific body, at most [`MAX_BODY`] bytes.
    pub body: Vec<u8>,
}

/// A parsed signal whose signature has not been checked yet.
#[derive(Debug)]
pub struct Unverified {
    /// The fields.
    pub signal: Signal,
    /// Which key it claims to be signed with (always the kind's key: any
    /// other pairing is refused when parsing).
    pub key: KeyUsed,
    signed: Vec<u8>,
    sig: Vec<u8>,
}

/// The replay series a signal belongs to.
pub type Series = (u64, KeyUsed, u32, Kind);

impl Signal {
    fn signed_bytes(&self) -> Result<Vec<u8>, Error> {
        if self.body.len() > MAX_BODY || self.counter == 0 {
            return Err(Error::Malformed);
        }
        let mut v = Vec::with_capacity(HEAD + self.body.len() + SIGNATURE_LEN);
        v.extend_from_slice(MAGIC);
        v.extend_from_slice(&self.vault_id);
        v.extend_from_slice(&self.issuer.to_le_bytes());
        v.extend_from_slice(&self.counter.to_le_bytes());
        v.extend_from_slice(&self.issued_at.to_le_bytes());
        v.push(self.kind as u8);
        v.push(self.kind.key() as u8);
        v.extend_from_slice(&self.key_epoch.to_le_bytes());
        v.extend_from_slice(&(self.body.len() as u16).to_le_bytes());
        v.extend_from_slice(&self.body);
        Ok(v)
    }

    /// Sign a panic with the standby key.
    pub fn sign_standby(&self, key: &StandbyKey) -> Result<Vec<u8>, Error> {
        if self.kind.key() != KeyUsed::Standby {
            return Err(Error::Unsupported);
        }
        let mut v = self.signed_bytes()?;
        let sig = key.sign_for(SignContext::Signal, &v)?;
        v.extend_from_slice(&sig);
        Ok(v)
    }

    /// Sign a travel restore or revocation notice with the device key.
    pub fn sign_device(&self, key: &DeviceKey) -> Result<Vec<u8>, Error> {
        if self.kind.key() != KeyUsed::Device {
            return Err(Error::Unsupported);
        }
        let mut v = self.signed_bytes()?;
        let sig = key.sign_for(SignContext::Signal, &v)?;
        v.extend_from_slice(&sig);
        Ok(v)
    }

    /// The replay series this signal counts in.
    pub fn series(&self) -> Series {
        (self.issuer, self.kind.key(), self.key_epoch, self.kind)
    }
}

/// Parse a signal (5.2 step 1): wrong magic, unknown kind, a key byte that
/// does not fit the kind, a body over 4,096 bytes, a zero counter, or
/// trailing bytes are refused.
pub fn parse(bytes: &[u8]) -> Result<Unverified, Error> {
    if bytes.len() < HEAD + SIGNATURE_LEN || &bytes[..8] != MAGIC {
        return Err(Error::Malformed);
    }
    let u64_at = |o: usize| u64::from_le_bytes(bytes[o..o + 8].try_into().expect("8 bytes"));
    let kind = Kind::from_u8(bytes[48])?;
    let key = match bytes[49] {
        1 => KeyUsed::Standby,
        2 => KeyUsed::Device,
        _ => return Err(Error::Malformed),
    };
    if key != kind.key() {
        return Err(Error::Malformed);
    }
    let body_len = u16::from_le_bytes([bytes[54], bytes[55]]) as usize;
    if body_len > MAX_BODY || bytes.len() != HEAD + body_len + SIGNATURE_LEN {
        return Err(Error::Malformed);
    }
    let counter = u64_at(32);
    if counter == 0 {
        return Err(Error::Malformed);
    }
    let end = HEAD + body_len;
    Ok(Unverified {
        signal: Signal {
            vault_id: bytes[8..24].try_into().expect("16 bytes"),
            issuer: u64_at(24),
            counter,
            issued_at: u64_at(40),
            kind,
            key_epoch: u32::from_le_bytes(bytes[50..54].try_into().expect("4 bytes")),
            body: bytes[HEAD..end].to_vec(),
        },
        key,
        signed: bytes[..end].to_vec(),
        sig: bytes[end..].to_vec(),
    })
}

impl Unverified {
    /// Check a panic's signature with the issuer's standby key.
    pub fn verify_standby(self, key: &StandbyPublic) -> Result<Signal, Error> {
        if self.key != KeyUsed::Standby
            || !key.verify_for(SignContext::Signal, &self.signed, &self.sig)
        {
            return Err(Error::BadSignature);
        }
        Ok(self.signal)
    }

    /// Check a device-key signal's signature (only while unlocked: the
    /// registry that names device keys is inside the vault).
    pub fn verify_device(self, key: &DevicePublic) -> Result<Signal, Error> {
        if self.key != KeyUsed::Device
            || !key.verify_for(SignContext::Signal, &self.signed, &self.sig)
        {
            return Err(Error::BadSignature);
        }
        Ok(self.signal)
    }
}

/// Replay and jump rule (3.1, 5.2 step 5): accept `counter` after `last`
/// (`None` for the first signal seen in the series) only if
/// `last < counter <= last + 1024`; the first must be `1..=1024`.
pub fn counter_ok(last: Option<u64>, counter: u64) -> bool {
    let last = last.unwrap_or(0);
    counter > last && counter - last <= MAX_JUMP
}

/// Who a panic applies to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Scope {
    /// Every device.
    All,
    /// Every device except the issuer.
    AllButIssuer,
    /// Only these devices (at most [`MAX_LISTED`]).
    Listed(Vec<u64>),
}

/// A panic body (kind 1, 3.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Panic {
    /// Who must lock.
    pub scope: Scope,
    /// Next unlock needs the password and factor (always set by current
    /// clients).
    pub full_unlock_next: bool,
    /// Clear the clipboard.
    pub clear_clipboard: bool,
    /// Ask paired clients to drop their caches.
    pub stop_client_caches: bool,
}

impl Panic {
    /// Encode the body.
    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let (scope, ids): (u8, &[u64]) = match &self.scope {
            Scope::All => (1, &[]),
            Scope::AllButIssuer => (2, &[]),
            Scope::Listed(ids) => {
                let mut d = ids.clone();
                d.sort_unstable();
                d.dedup();
                if ids.is_empty() || ids.len() > MAX_LISTED || d.len() != ids.len() {
                    return Err(Error::Malformed);
                }
                (3, ids)
            }
        };
        let flags = u8::from(self.full_unlock_next)
            | (u8::from(self.clear_clipboard) << 1)
            | (u8::from(self.stop_client_caches) << 2);
        let mut v = vec![scope, flags, 0, 0];
        v.extend_from_slice(&(ids.len() as u32).to_le_bytes());
        for id in ids {
            v.extend_from_slice(&id.to_le_bytes());
        }
        Ok(v)
    }

    /// Decode a body; unknown scopes and flags, non-zero reserved bytes,
    /// and lengths that do not match are refused.
    pub fn decode(b: &[u8]) -> Result<Panic, Error> {
        if b.len() < 8 || b[2] != 0 || b[3] != 0 || b[1] & !0b111 != 0 {
            return Err(Error::Malformed);
        }
        let count = u32::from_le_bytes(b[4..8].try_into().expect("4 bytes")) as usize;
        if count > MAX_LISTED || b.len() != 8 + 8 * count {
            return Err(Error::Malformed);
        }
        let ids: Vec<u64> = b[8..]
            .as_chunks::<8>()
            .0
            .iter()
            .map(|c| u64::from_le_bytes(*c))
            .collect();
        let mut sorted = ids.clone();
        sorted.sort_unstable();
        sorted.dedup();
        if sorted.len() != ids.len() {
            return Err(Error::Malformed);
        }
        let scope = match (b[0], count) {
            (1, 0) => Scope::All,
            (2, 0) => Scope::AllButIssuer,
            (3, 1..) => Scope::Listed(ids),
            _ => return Err(Error::Malformed),
        };
        Ok(Panic {
            scope,
            full_unlock_next: b[1] & 1 != 0,
            clear_clipboard: b[1] & 2 != 0,
            stop_client_caches: b[1] & 4 != 0,
        })
    }

    /// Whether device `me` must act on this panic from `issuer`.
    pub fn applies_to(&self, issuer: u64, me: u64) -> bool {
        match &self.scope {
            Scope::All => true,
            Scope::AllButIssuer => me != issuer,
            Scope::Listed(ids) => ids.contains(&me),
        }
    }
}

/// A revocation notice body (kind 3): advisory only, it asks receivers to
/// sync now and never changes whom they trust.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RevocationNotice {
    /// The revoked device.
    pub device_id: u64,
    /// Its device key fingerprint.
    pub device_fp: [u8; 32],
    /// Its standby key fingerprint.
    pub standby_fp: [u8; 32],
    /// When it was revoked.
    pub at: u64,
}

impl RevocationNotice {
    /// Encode the 80-byte body.
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(80);
        v.extend_from_slice(&self.device_id.to_le_bytes());
        v.extend_from_slice(&self.device_fp);
        v.extend_from_slice(&self.standby_fp);
        v.extend_from_slice(&self.at.to_le_bytes());
        v
    }

    /// Decode; anything but 80 bytes is refused.
    pub fn decode(b: &[u8]) -> Result<RevocationNotice, Error> {
        if b.len() != 80 {
            return Err(Error::Malformed);
        }
        Ok(RevocationNotice {
            device_id: u64::from_le_bytes(b[0..8].try_into().expect("8 bytes")),
            device_fp: b[8..40].try_into().expect("32 bytes"),
            standby_fp: b[40..72].try_into().expect("32 bytes"),
            at: u64::from_le_bytes(b[72..80].try_into().expect("8 bytes")),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::TestRng;
    use sha2::{Digest, Sha256};

    fn standby() -> StandbyKey {
        StandbyKey::generate(&mut TestRng(1)).unwrap()
    }

    fn panic_signal(counter: u64) -> Signal {
        Signal {
            vault_id: [7; 16],
            issuer: 42,
            counter,
            issued_at: 1_800_000_000,
            kind: Kind::Panic,
            key_epoch: 0,
            body: Panic {
                scope: Scope::AllButIssuer,
                full_unlock_next: true,
                clear_clipboard: true,
                stop_client_caches: false,
            }
            .encode()
            .unwrap(),
        }
    }

    #[test]
    fn panic_round_trip_and_known_answer() {
        let k = standby();
        let bytes = panic_signal(1).sign_standby(&k).unwrap();
        assert_eq!(bytes.len(), HEAD + 8 + SIGNATURE_LEN);
        let s = parse(&bytes).unwrap().verify_standby(&k.public()).unwrap();
        assert_eq!(s, panic_signal(1));
        let p = Panic::decode(&s.body).unwrap();
        assert!(p.applies_to(42, 1) && !p.applies_to(42, 42));
        assert_eq!(s.series(), (42, KeyUsed::Standby, 0, Kind::Panic));
        // Deterministic signatures: the whole signal is a vector.
        let h: String = Sha256::digest(&bytes)
            .iter()
            .map(|x| format!("{x:02x}"))
            .collect();
        assert_eq!(h, PANIC_SHA256);
    }

    const PANIC_SHA256: &str = "447cab76ddb579176cfe3608af17fb2cee9c7084d37f099070ef97ea6b6bc590";

    #[test]
    fn kinds_need_their_own_key() {
        let s = standby();
        let d = DeviceKey::generate(&mut TestRng(2)).unwrap();
        // A standby key cannot sign a device-key kind and vice versa.
        let mut notice = panic_signal(1);
        notice.kind = Kind::RevocationNotice;
        notice.body = RevocationNotice {
            device_id: 9,
            device_fp: [1; 32],
            standby_fp: [2; 32],
            at: 5,
        }
        .encode();
        assert!(notice.sign_standby(&s).is_err());
        assert!(panic_signal(1).sign_device(&d).is_err());
        let ok = notice.sign_device(&d).unwrap();
        let v = parse(&ok).unwrap();
        assert_eq!(v.key, KeyUsed::Device);
        // Checking with the wrong kind of key fails, whatever the bytes.
        assert!(parse(&ok).unwrap().verify_standby(&s.public()).is_err());
        let sig = v.verify_device(&d.public()).unwrap();
        assert_eq!(RevocationNotice::decode(&sig.body).unwrap().device_id, 9);

        // Swapping the key byte or the kind byte is refused at parse time,
        // and a hand-made "standby-signed revocation" never verifies.
        let p = panic_signal(1).sign_standby(&s).unwrap();
        let mut t = p.clone();
        t[49] = 2;
        assert!(parse(&t).is_err());
        let mut t = p.clone();
        t[48] = 3;
        assert!(parse(&t).is_err());
        let mut t = p.clone();
        t[48] = 3;
        t[49] = 2;
        assert!(parse(&t).unwrap().verify_device(&d.public()).is_err());
    }

    #[test]
    fn hostile_bytes_are_refused() {
        let k = standby();
        let pk = k.public();
        let good = panic_signal(5).sign_standby(&k).unwrap();
        // Every byte of the signed part, and a spread of signature bytes
        // (each check runs ML-DSA, slow in debug builds), is covered.
        let sig_picks = (HEAD + 8..good.len()).step_by(41).chain([good.len() - 1]);
        for i in (0..HEAD + 8).chain(sig_picks) {
            let mut t = good.clone();
            t[i] ^= 1;
            let ok = parse(&t).and_then(|u| u.verify_standby(&pk)).is_ok();
            assert!(!ok, "byte {i}");
        }
        for n in [0, 8, HEAD, good.len() - 1] {
            assert!(parse(&good[..n]).is_err());
        }
        let mut long = good.clone();
        long.push(0);
        assert!(parse(&long).is_err());
        // Body too long, zero counter, unknown kind.
        let mut s = panic_signal(1);
        s.body = vec![0; MAX_BODY + 1];
        assert!(s.sign_standby(&k).is_err());
        assert!(panic_signal(0).sign_standby(&k).is_err());
        let mut t = good.clone();
        t[48] = 9;
        assert_eq!(parse(&t).err(), Some(Error::Unsupported));
        // Another standby key.
        let other = StandbyKey::generate(&mut TestRng(3)).unwrap();
        assert!(
            parse(&good)
                .unwrap()
                .verify_standby(&other.public())
                .is_err()
        );
    }

    #[test]
    fn replay_and_jump_rules() {
        assert!(counter_ok(None, 1));
        assert!(counter_ok(None, MAX_JUMP));
        assert!(!counter_ok(None, MAX_JUMP + 1));
        assert!(!counter_ok(None, 0));
        assert!(counter_ok(Some(10), 11));
        assert!(!counter_ok(Some(10), 10));
        assert!(!counter_ok(Some(10), 9));
        assert!(counter_ok(Some(10), 10 + MAX_JUMP));
        assert!(!counter_ok(Some(10), 11 + MAX_JUMP));
        assert!(!counter_ok(Some(10), u64::MAX));
        assert!(!counter_ok(Some(u64::MAX), u64::MAX));
        assert!(counter_ok(Some(u64::MAX - 1), u64::MAX));
        // Series are kept apart by key epoch and kind.
        let mut a = panic_signal(1);
        let s1 = a.series();
        a.key_epoch = 1;
        assert_ne!(a.series(), s1);
        a.kind = Kind::TravelRestore;
        assert_ne!(a.series().1, s1.1);
    }

    #[test]
    fn panic_bodies() {
        for scope in [
            Scope::All,
            Scope::AllButIssuer,
            Scope::Listed(vec![1, 2, 3]),
        ] {
            let p = Panic {
                scope,
                full_unlock_next: true,
                clear_clipboard: false,
                stop_client_caches: true,
            };
            assert_eq!(Panic::decode(&p.encode().unwrap()).unwrap(), p);
        }
        let listed = |n: usize| Panic {
            scope: Scope::Listed((0..n as u64).collect()),
            full_unlock_next: true,
            clear_clipboard: false,
            stop_client_caches: false,
        };
        assert!(listed(0).encode().is_err());
        assert!(listed(MAX_LISTED + 1).encode().is_err());
        assert!(listed(MAX_LISTED).encode().is_ok());
        assert!(listed(2).applies_to(9, 1) && !listed(2).applies_to(9, 5));
        let ok = listed(1).encode().unwrap();
        for bad in [
            &[1u8, 1, 0, 0, 1, 0, 0, 0][..], // scope 1 with ids
            &[3, 1, 0, 0, 0, 0, 0, 0],       // scope 3 without
            &[4, 1, 0, 0, 0, 0, 0, 0],       // unknown scope
            &[1, 8, 0, 0, 0, 0, 0, 0],       // unknown flag
            &[1, 1, 1, 0, 0, 0, 0, 0],       // reserved byte
            &[1, 1, 0, 0, 0, 0, 0],          // short
            &[1, 1, 0, 0, 0xff, 0xff, 0xff, 0xff],
            &ok[..ok.len() - 1],
        ] {
            assert!(Panic::decode(bad).is_err(), "{bad:?}");
        }
        assert!(RevocationNotice::decode(&[0; 79]).is_err());
        assert!(RevocationNotice::decode(&[0; 81]).is_err());
    }

    #[test]
    fn more_hostile_frames() {
        let k = standby();
        let good = panic_signal(1).sign_standby(&k).unwrap();
        // Zero counter in a frame, however it was made.
        let mut t = good.clone();
        t[32..40].fill(0);
        assert_eq!(parse(&t).err(), Some(Error::Malformed));
        // body_len 4097 with a matching total length.
        let mut t = good[..HEAD].to_vec();
        t[54..56].copy_from_slice(&4097u16.to_le_bytes());
        t.resize(HEAD + 4097 + SIGNATURE_LEN, 0);
        assert_eq!(parse(&t).err(), Some(Error::Malformed));
        // Key bytes other than 1 and 2.
        for key in [0u8, 3, 4, 0x7f, 0xff] {
            let mut t = good.clone();
            t[49] = key;
            assert_eq!(parse(&t).err(), Some(Error::Malformed), "key {key}");
        }
        // Duplicate listed devices.
        let dup = Panic {
            scope: Scope::Listed(vec![4, 4]),
            full_unlock_next: true,
            clear_clipboard: false,
            stop_client_caches: false,
        };
        assert!(dup.encode().is_err());
        let mut b = vec![3u8, 1, 0, 0, 2, 0, 0, 0];
        b.extend_from_slice(&4u64.to_le_bytes());
        b.extend_from_slice(&4u64.to_le_bytes());
        assert!(Panic::decode(&b).is_err());
    }

    proptest::proptest! {
        #[test]
        fn parse_with_magic_never_panics(
            b in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..(HEAD + 64 + SIGNATURE_LEN))
        ) {
            let mut f = MAGIC.to_vec();
            f.extend_from_slice(&b);
            if let Ok(u) = parse(&f) {
                proptest::prop_assert_eq!(u.key, u.signal.kind.key());
                proptest::prop_assert!(u.signal.counter > 0);
                proptest::prop_assert!(u.signal.body.len() <= MAX_BODY);
            }
        }

        #[test]
        fn parse_never_panics(b in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..4000)) {
            let _ = parse(&b);
            let _ = Panic::decode(&b);
            let _ = RevocationNotice::decode(&b);
        }
    }
}
