//! The device registry (docs/design/device-management.md 3.3): one synced
//! setting per device, `device/<16 hex device_id>`, written only by that
//! device and signed with its device key (context `secret-vault/device/v1`).
//! Older versions keep the settings without reading them (format.md 5.2).

use serde::{Deserialize, Serialize};

use crate::Error;
use crate::device::{DeviceKey, DevicePublic, StandbyPublic};
use crate::format;
use crate::identity::SignContext;

/// Prefix of every registry setting name.
pub const SETTING_PREFIX: &str = "device/";
/// Longest device name, in bytes.
pub const MAX_NAME: usize = 64;
/// Most slots a device may list as its own.
pub const MAX_LOCAL_SLOTS: usize = 16;
/// Highest key epoch a record may carry. It is also the range of the signal
/// frame's `key_epoch` (a `u32`, signal.rs), so the two always agree, and it
/// leaves no way to wrap or overflow by counting up: a record above it is
/// refused, and a device that reaches it stops replacing keys.
pub const MAX_KEY_EPOCH: u64 = u32::MAX as u64;
/// Most devices a reader remembers a highest epoch for ([`Seen`]).
pub const MAX_SEEN: usize = 1024;

/// The operating system a device runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Platform {
    /// Linux.
    Linux = 1,
    /// Windows.
    Windows = 2,
    /// macOS.
    MacOs = 3,
    /// iOS.
    Ios = 4,
    /// Android.
    Android = 5,
}

impl Platform {
    /// The platform this program was built for.
    pub fn current() -> Platform {
        if cfg!(windows) {
            Platform::Windows
        } else if cfg!(target_os = "macos") {
            Platform::MacOs
        } else if cfg!(target_os = "ios") {
            Platform::Ios
        } else if cfg!(target_os = "android") {
            Platform::Android
        } else {
            Platform::Linux
        }
    }

    fn from_u8(b: u8) -> Result<Platform, Error> {
        Ok(match b {
            1 => Platform::Linux,
            2 => Platform::Windows,
            3 => Platform::MacOs,
            4 => Platform::Ios,
            5 => Platform::Android,
            _ => return Err(Error::Malformed),
        })
    }

    /// A short name to show.
    pub fn name(self) -> &'static str {
        match self {
            Platform::Linux => "Linux",
            Platform::Windows => "Windows",
            Platform::MacOs => "macOS",
            Platform::Ios => "iPhone or iPad",
            Platform::Android => "Android",
        }
    }
}

/// What a device says about itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceRecord {
    /// The device's id (its merge-clock id).
    pub device_id: u64,
    /// A name the person chose, at most 64 bytes.
    pub name: String,
    /// Its operating system.
    pub platform: Platform,
    /// When it enrolled (seconds since the Unix epoch).
    pub created: u64,
    /// Its device key.
    pub device_pub: DevicePublic,
    /// Its standby key.
    pub standby_pub: StandbyPublic,
    /// +1 each time the device replaces its keys.
    pub key_epoch: u64,
    /// The cloud server's id for this device (16 hex), if it uses cloud sync.
    pub cloud_device: Option<String>,
    /// Slots only this device can use (TPM, Hello, Secure Enclave).
    pub local_slots: Vec<[u8; 16]>,
    /// The day it was last unlocked (rounded down to 00:00 UTC).
    pub last_seen: u64,
}

#[derive(Serialize, Deserialize)]
struct Unsigned {
    version: u8,
    device_id: u64,
    name: String,
    platform: u8,
    created: u64,
    device_pub: Vec<u8>,
    standby_pub: Vec<u8>,
    key_epoch: u64,
    cloud_device: Option<String>,
    local_slots: Vec<[u8; 16]>,
    last_seen: u64,
}

#[derive(Serialize, Deserialize)]
struct Signed {
    record: Vec<u8>,
    sig: Vec<u8>,
}

/// Round a time down to the start of its day (UTC), as `last_seen` is kept.
pub fn day(t: u64) -> u64 {
    t - t % 86_400
}

/// The setting name for a device.
pub fn setting_name(device_id: u64) -> String {
    format!("{SETTING_PREFIX}{device_id:016x}")
}

/// Whether `name` is a valid device name: 1..=64 bytes, no leading or
/// trailing space, and no control, format (bidi overrides, zero-width) or
/// line/paragraph separator characters that could make it look like another.
pub fn name_ok(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME
        && name.trim() == name
        && !name.chars().any(|c| {
            c.is_control()
                || matches!(c,
                    '\u{00ad}' | '\u{061c}' | '\u{180e}' | '\u{200b}'..='\u{200f}'
                    | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
                    | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e007f}')
        })
}

impl DeviceRecord {
    fn check(&self) -> Result<(), Error> {
        if !name_ok(&self.name)
            || self.local_slots.len() > MAX_LOCAL_SLOTS
            || self
                .cloud_device
                .as_ref()
                .is_some_and(|c| c.len() != 16 || !c.bytes().all(|b| b.is_ascii_hexdigit()))
            || !self.last_seen.is_multiple_of(86_400)
            || self.key_epoch > MAX_KEY_EPOCH
        {
            return Err(Error::Malformed);
        }
        self.device_pub.check()?;
        self.standby_pub.check()
    }

    fn unsigned(&self) -> Unsigned {
        Unsigned {
            version: 1,
            device_id: self.device_id,
            name: self.name.clone(),
            platform: self.platform as u8,
            created: self.created,
            device_pub: self.device_pub.to_bytes(),
            standby_pub: self.standby_pub.to_bytes(),
            key_epoch: self.key_epoch,
            cloud_device: self.cloud_device.clone(),
            local_slots: self.local_slots.clone(),
            last_seen: self.last_seen,
        }
    }

    /// Sign with this device's key and encode as the setting's value. The key
    /// must be the record's own device key.
    pub fn sign(&self, key: &DeviceKey) -> Result<Vec<u8>, Error> {
        self.check()?;
        if key.public() != self.device_pub {
            return Err(Error::FactorMismatch);
        }
        let record = format::encode(&self.unsigned());
        let sig = key.sign_for(SignContext::Device, &record)?;
        Ok(format::encode(&Signed { record, sig }))
    }

    /// Decode the value of setting `name` and check it: the name must be
    /// this record's device, the record well formed, and the signature made
    /// by the device key it names.
    pub fn open(name: &str, value: &[u8]) -> Result<DeviceRecord, Error> {
        let s: Signed = format::decode_canonical(value)?;
        let u: Unsigned = format::decode_canonical(&s.record)?;
        if u.version != 1 || name != setting_name(u.device_id) {
            return Err(Error::Malformed);
        }
        let r = DeviceRecord {
            device_id: u.device_id,
            name: u.name,
            platform: Platform::from_u8(u.platform)?,
            created: u.created,
            device_pub: DevicePublic::from_bytes(&u.device_pub)?,
            standby_pub: StandbyPublic::from_bytes(&u.standby_pub)?,
            key_epoch: u.key_epoch,
            cloud_device: u.cloud_device,
            local_slots: u.local_slots,
            last_seen: u.last_seen,
        };
        r.check()?;
        if !r
            .device_pub
            .verify_for(SignContext::Device, &s.record, &s.sig)
        {
            return Err(Error::BadSignature);
        }
        Ok(r)
    }
}

/// Whether `name` has the shape of a registry setting name
/// (`device/` and 16 lower-case hex digits). A cheap test, run before the
/// signature is checked.
pub fn name_shape_ok(name: &str) -> bool {
    name.strip_prefix(SETTING_PREFIX).is_some_and(|h| {
        h.len() == 16
            && h.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// The epoch for a device's next record. `filed` is the epoch of the record
/// this device itself signed under its id (if any) and whether its keys are
/// still the ones in it; `seen` is the highest epoch it ever published or
/// saw under its id. The epoch only goes up, and `None` means it cannot (it
/// would pass [`MAX_KEY_EPOCH`]): no wrapping, no panic.
pub fn next_epoch(filed: Option<(u64, bool)>, seen: u64) -> Option<u64> {
    let seen = seen.max(filed.map_or(0, |f| f.0));
    let n = match filed {
        None if seen == 0 => 0,
        Some((epoch, true)) => epoch.max(seen),
        _ => seen.checked_add(1)?,
    };
    (n <= MAX_KEY_EPOCH).then_some(n)
}

/// What a device lists as its own that nothing else lays claim to: the
/// record is whatever its signer says, so a device could list another
/// device's slots or server id, and a revoke of the first (design 4.2 steps
/// 3 and 4) must not delete them. Anything also listed by another record is
/// contested and left out. Returns nothing for an id with no record.
pub fn owned_claims(target: u64, records: &[DeviceRecord]) -> (Vec<[u8; 16]>, Option<String>) {
    let Some(t) = records.iter().find(|r| r.device_id == target) else {
        return (Vec::new(), None);
    };
    let others = || records.iter().filter(|r| r.device_id != target);
    let slots = t
        .local_slots
        .iter()
        .filter(|s| !others().any(|o| o.local_slots.contains(s)))
        .copied()
        .collect();
    let cloud = t.cloud_device.clone().filter(|c| {
        !others().any(|o| {
            o.cloud_device
                .as_ref()
                .is_some_and(|x| x.eq_ignore_ascii_case(c))
        })
    });
    (slots, cloud)
}

/// How a record compares with what this reader saw before.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Standing {
    /// New, newer, or the same.
    Fine,
    /// An older epoch than one seen before: an old record filed again.
    RolledBack,
    /// The same epoch under a different device key.
    KeyChanged,
}

/// The highest key epoch each reader has seen per device id, with the key
/// fingerprint it came with. Records carry no vault id and no chain, so
/// without this a reader would accept any old record of a device filed
/// again (trust on first use; docs/threat-model.md).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Seen(std::collections::BTreeMap<u64, (u64, [u8; 32])>);

impl Seen {
    /// Decode a saved table; anything malformed is an empty table.
    pub fn from_bytes(b: &[u8]) -> Seen {
        if !b.len().is_multiple_of(48) || b.len() / 48 > MAX_SEEN {
            return Seen::default();
        }
        Seen(
            b.as_chunks::<48>()
                .0
                .iter()
                .map(|c| {
                    let id = u64::from_le_bytes(c[..8].try_into().expect("8"));
                    let ep = u64::from_le_bytes(c[8..16].try_into().expect("8"));
                    (id, (ep, c[16..].try_into().expect("32")))
                })
                .collect(),
        )
    }

    /// The saved form.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(self.0.len() * 48);
        for (id, (ep, fp)) in &self.0 {
            v.extend_from_slice(&id.to_le_bytes());
            v.extend_from_slice(&ep.to_le_bytes());
            v.extend_from_slice(fp);
        }
        v
    }

    /// Compare a verified record with the table and take it in if it is
    /// newer. A flagged record does not change the table.
    pub fn observe(&mut self, r: &DeviceRecord) -> Standing {
        let fp = r.device_pub.fingerprint();
        match self.0.get(&r.device_id).copied() {
            None => {
                if self.0.len() < MAX_SEEN {
                    self.0.insert(r.device_id, (r.key_epoch, fp));
                }
                Standing::Fine
            }
            Some((ep, _)) if r.key_epoch > ep => {
                self.0.insert(r.device_id, (r.key_epoch, fp));
                Standing::Fine
            }
            Some((ep, _)) if r.key_epoch < ep => Standing::RolledBack,
            Some((_, f)) if f == fp => Standing::Fine,
            Some(_) => Standing::KeyChanged,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::StandbyKey;
    use crate::rng::SecureRandom;
    use crate::tests::TestRng;

    fn record(d: &DeviceKey, s: &StandbyKey) -> DeviceRecord {
        DeviceRecord {
            device_id: 0x1234,
            name: "Work laptop".into(),
            platform: Platform::Linux,
            created: 1_800_000_000,
            device_pub: d.public(),
            standby_pub: s.public(),
            key_epoch: 0,
            cloud_device: Some("00112233aabbccdd".into()),
            local_slots: vec![[1; 16]],
            last_seen: day(1_800_100_000),
        }
    }

    #[test]
    fn round_trip_and_size() {
        let mut rng = TestRng(1);
        let (d, s) = (
            DeviceKey::generate(&mut rng).unwrap(),
            StandbyKey::generate(&mut rng).unwrap(),
        );
        let r = record(&d, &s);
        let v = r.sign(&d).unwrap();
        // Fits a setting (format.md 5.2) with room to spare.
        assert!(v.len() < 12 * 1024, "{}", v.len());
        assert_eq!(DeviceRecord::open(&setting_name(0x1234), &v).unwrap(), r);
        assert_eq!(setting_name(0x1234), "device/0000000000001234");
    }

    #[test]
    fn hostile_records_are_refused() {
        let mut rng = TestRng(2);
        let (d, s) = (
            DeviceKey::generate(&mut rng).unwrap(),
            StandbyKey::generate(&mut rng).unwrap(),
        );
        let other = DeviceKey::generate(&mut rng).unwrap();
        let r = record(&d, &s);
        let v = r.sign(&d).unwrap();
        // Filed under another device's name.
        assert!(DeviceRecord::open(&setting_name(0x1235), &v).is_err());
        assert!(DeviceRecord::open("device/1234", &v).is_err());
        // Signed by a key other than the one it names.
        assert_eq!(r.sign(&other).err(), Some(Error::FactorMismatch));
        let mut forged = r.clone();
        forged.device_pub = other.public();
        let fv = forged.sign(&other).unwrap();
        let s2: Signed = format::decode_canonical(&fv).unwrap();
        let s1: Signed = format::decode_canonical(&v).unwrap();
        let swapped = format::encode(&Signed {
            record: s1.record.clone(),
            sig: s2.sig,
        });
        assert_eq!(
            DeviceRecord::open(&setting_name(0x1234), &swapped).err(),
            Some(Error::BadSignature)
        );
        // Any change to the signed record or the signature.
        for i in (0..s1.record.len())
            .step_by(97)
            .chain([s1.record.len() - 1])
        {
            let mut rec = s1.record.clone();
            rec[i] ^= 1;
            let t = format::encode(&Signed {
                record: rec,
                sig: s1.sig.clone(),
            });
            assert!(
                DeviceRecord::open(&setting_name(0x1234), &t).is_err(),
                "{i}"
            );
        }
        // Bad fields are refused before signing.
        for bad in [
            DeviceRecord {
                name: String::new(),
                ..r.clone()
            },
            DeviceRecord {
                name: "x".repeat(MAX_NAME + 1),
                ..r.clone()
            },
            DeviceRecord {
                name: "a\nb".into(),
                ..r.clone()
            },
            DeviceRecord {
                name: "evil\u{202e}potpal".into(),
                ..r.clone()
            },
            DeviceRecord {
                name: "lap\u{200b}top".into(),
                ..r.clone()
            },
            DeviceRecord {
                name: " laptop".into(),
                ..r.clone()
            },
            DeviceRecord {
                cloud_device: Some("not hex at all!!".into()),
                ..r.clone()
            },
            DeviceRecord {
                local_slots: vec![[0; 16]; MAX_LOCAL_SLOTS + 1],
                ..r.clone()
            },
            DeviceRecord {
                last_seen: 5,
                ..r.clone()
            },
        ] {
            assert!(bad.sign(&d).is_err());
        }
        assert!(DeviceRecord::open(&setting_name(0x1234), b"junk").is_err());
        assert!(DeviceRecord::open(&setting_name(0x1234), &[]).is_err());
    }

    #[test]
    fn absurd_epochs_are_refused_and_never_wrap() {
        let mut rng = TestRng(3);
        let (d, s) = (
            DeviceKey::generate(&mut rng).unwrap(),
            StandbyKey::generate(&mut rng).unwrap(),
        );
        for e in [u64::MAX, u64::MAX - 1, MAX_KEY_EPOCH + 1] {
            let r = DeviceRecord {
                key_epoch: e,
                ..record(&d, &s)
            };
            assert!(r.sign(&d).is_err(), "{e}");
            // Even a record signed outside this code is not listed.
            let mut u = r.unsigned();
            u.key_epoch = e;
            let rec = format::encode(&u);
            let sig = d.sign_for(SignContext::Device, &rec).unwrap();
            let v = format::encode(&Signed { record: rec, sig });
            assert!(
                DeviceRecord::open(&setting_name(0x1234), &v).is_err(),
                "{e}"
            );
            // And counting up from it neither panics nor wraps.
            assert_eq!(next_epoch(None, e), None);
            assert_eq!(next_epoch(Some((0, false)), e), None);
            assert_eq!(next_epoch(Some((e, true)), 0), None);
        }
        let top = DeviceRecord {
            key_epoch: MAX_KEY_EPOCH,
            ..record(&d, &s)
        };
        assert!(top.sign(&d).is_ok());
        assert_eq!(next_epoch(Some((MAX_KEY_EPOCH, false)), 0), None);
        assert_eq!(next_epoch(None, 0), Some(0));
        assert_eq!(next_epoch(None, 4), Some(5));
        assert_eq!(next_epoch(Some((2, true)), 7), Some(7));
        assert_eq!(next_epoch(Some((2, false)), 2), Some(3));
    }

    #[test]
    fn a_device_cannot_claim_anothers_slots_or_server_id() {
        let mut rng = TestRng(4);
        let (d, s) = (
            DeviceKey::generate(&mut rng).unwrap(),
            StandbyKey::generate(&mut rng).unwrap(),
        );
        let (mut slot, mut other_slot) = ([0u8; 16], [0u8; 16]);
        crate::rng::OsRandom.fill(&mut slot).unwrap();
        crate::rng::OsRandom.fill(&mut other_slot).unwrap();
        let victim = DeviceRecord {
            device_id: 1,
            cloud_device: Some("00112233aabbccdd".into()),
            local_slots: vec![slot],
            ..record(&d, &s)
        };
        let liar = DeviceRecord {
            device_id: 2,
            cloud_device: Some("00112233AABBCCDD".into()),
            local_slots: vec![slot, other_slot],
            ..record(&d, &s)
        };
        let all = [victim.clone(), liar.clone()];
        // Contested: neither can have it deleted by the other's revoke.
        assert_eq!(owned_claims(2, &all), (vec![other_slot], None));
        assert_eq!(owned_claims(1, &all), (Vec::new(), None));
        // Alone, a device owns what it lists.
        assert_eq!(
            owned_claims(1, &all[..1]),
            (vec![slot], Some("00112233aabbccdd".into()))
        );
        assert_eq!(owned_claims(9, &all), (Vec::new(), None));
    }

    #[test]
    fn readers_flag_rolled_back_and_swapped_records() {
        let mut rng = TestRng(9);
        let (d, s) = (
            DeviceKey::generate(&mut rng).unwrap(),
            StandbyKey::generate(&mut rng).unwrap(),
        );
        let d2 = DeviceKey::generate(&mut rng).unwrap();
        let r1 = DeviceRecord {
            key_epoch: 1,
            ..record(&d, &s)
        };
        let r2 = DeviceRecord {
            key_epoch: 2,
            device_pub: d2.public(),
            ..record(&d, &s)
        };
        let mut seen = Seen::default();
        assert_eq!(seen.observe(&r1), Standing::Fine);
        assert_eq!(seen.observe(&r1), Standing::Fine);
        assert_eq!(seen.observe(&r2), Standing::Fine);
        assert_eq!(seen.observe(&r1), Standing::RolledBack);
        let swapped = DeviceRecord {
            device_pub: d.public(),
            ..r2.clone()
        };
        assert_eq!(seen.observe(&swapped), Standing::KeyChanged);
        assert_eq!(seen.observe(&r2), Standing::Fine);
        assert_eq!(Seen::from_bytes(&seen.to_bytes()), seen);
        assert_eq!(Seen::from_bytes(b"junk"), Seen::default());
    }
}
