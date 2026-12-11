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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::device::StandbyKey;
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
}
