//! Unit tests, including negative vectors that need access to internals.

use sha2::{Digest, Sha256};

use crate::format::{self, Header, ParsedVault, SealedBody};
use crate::*;

/// Deterministic generator for reproducible test vectors: SHA-256 in counter mode.
pub(crate) struct TestRng(pub(crate) u64);

impl SecureRandom for TestRng {
    fn fill(&mut self, buf: &mut [u8]) -> Result<(), Error> {
        for chunk in buf.chunks_mut(32) {
            let d = Sha256::new()
                .chain_update(b"vault-core test rng")
                .chain_update(self.0.to_le_bytes())
                .finalize();
            self.0 += 1;
            chunk.copy_from_slice(&d[..chunk.len()]);
        }
        Ok(())
    }
}

const PW: &str = "correct horse battery staple";
const COST: KdfCost = KdfCost::MINIMUM;

fn fido2(uv: bool) -> Factor {
    Factor::PasswordFido2 {
        credential_id: vec![7; 64],
        rp_id: "vault.example".into(),
        prf_input: [9; 32],
        require_uv: uv,
    }
}

struct Fixture {
    bytes: Vec<u8>,
    pw_slot: SlotId,
    fido_slot: SlotId,
    rec_slot: SlotId,
    code: String,
    items: [ItemId; 2],
}

fn fixture(rng: &mut TestRng) -> Fixture {
    let mut v = Vault::new(rng).unwrap();
    let pw_slot = v
        .add_password_slot(rng, Factor::PasswordOnly, COST, PW, None, "password")
        .unwrap();
    let hw = HwKey::new([0xA5; 32]);
    let fido_slot = v
        .add_password_slot(rng, fido2(true), COST, PW, Some(&hw), "blue key")
        .unwrap();
    let (rec_slot, code) = v.add_recovery_slot(rng, "paper").unwrap();
    let a = v.new_item_id(rng).unwrap();
    let b = v.new_item_id(rng).unwrap();
    v.put_item(rng, &a, b"item a").unwrap();
    v.put_item(rng, &b, b"item b").unwrap();
    Fixture {
        bytes: v.to_bytes(rng).unwrap(),
        pw_slot,
        fido_slot,
        rec_slot,
        code: code.as_str().to_owned(),
        items: [a, b],
    }
}

fn pw(p: &str) -> Unlock<'_> {
    Unlock::Password {
        password: p,
        hw_key: None,
    }
}

fn unlock_pw(bytes: &[u8], slot: &SlotId) -> Result<Vault, Error> {
    ParsedVault::parse(bytes)?.unlock(slot, &pw(PW))
}

/// Rebuild a file from parts, recomputing nothing.
fn rebuild(header: &Header, mac: &[u8; 32], body: &SealedBody) -> Vec<u8> {
    format::assemble(&format::encode(header), mac, &format::encode(body))
}

#[test]
fn roundtrip_all_slot_kinds() {
    let f = fixture(&mut TestRng(0));
    let p = ParsedVault::parse(&f.bytes).unwrap();
    assert_eq!(p.slots().count(), 3);

    let v = p.unlock(&f.pw_slot, &pw(PW)).unwrap();
    assert_eq!(v.generation(), 1);
    assert_eq!(&*v.get_item(&f.items[0]).unwrap(), b"item a");
    assert_eq!(&*v.get_item(&f.items[1]).unwrap(), b"item b");
    assert_eq!(v.slot_label(&f.fido_slot), Some("blue key"));

    let hw = HwKey::new([0xA5; 32]);
    p.unlock(
        &f.fido_slot,
        &Unlock::Password {
            password: PW,
            hw_key: Some(&hw),
        },
    )
    .unwrap();
    p.unlock(&f.rec_slot, &Unlock::Recovery { code: &f.code })
        .unwrap();
}

#[test]
fn golden_file_is_stable() {
    // Pins the exact encoding. If this changes, the on-disk format changed:
    // bump format_version or fix the regression.
    let f = fixture(&mut TestRng(0));
    let digest = Sha256::digest(&f.bytes);
    let hex: String = digest.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(f.bytes.len(), GOLDEN_LEN, "golden length changed");
    assert_eq!(hex, GOLDEN_SHA256, "golden digest changed");
}

const GOLDEN_LEN: usize = 4890;
const GOLDEN_SHA256: &str = "97b6e14f314a9fb3447190fd79ad010007a05330e8a3d831503d652a19eb9bbb";

#[test]
fn body_v2_files_still_open() {
    // The golden file as written before retired keys (section 5.1).
    let old = include_bytes!("testdata/body-v2.svault");
    let f = fixture(&mut TestRng(0));
    let mut v = unlock_pw(old, &f.pw_slot).unwrap();
    assert_eq!(v.generation(), 1);
    assert_eq!(&*v.get_item(&f.items[0]).unwrap(), b"item a");
    assert!(v.retired_keys.is_empty());
    v.put_item(&mut TestRng(1), &f.items[0], b"edited").unwrap();
    let bytes = v.to_bytes(&mut TestRng(2)).unwrap();
    assert!(unlock_pw(&bytes, &f.pw_slot).is_ok());
}

#[test]
fn body_v1_files_still_open() {
    // The golden file as written before body v2 (section 5.1), by the same
    // fixture: slot and item IDs match.
    let old = include_bytes!("testdata/body-v1.svault");
    let f = fixture(&mut TestRng(0));
    let mut v = unlock_pw(old, &f.pw_slot).unwrap();
    assert_eq!(v.generation(), 1);
    assert_eq!(&*v.get_item(&f.items[0]).unwrap(), b"item a");
    assert_eq!(v.slot_label(&f.fido_slot), Some("blue key"));

    let mut rng = TestRng(1);
    v.set_device(7);
    v.put_item(&mut rng, &f.items[0], b"item a2").unwrap();
    let newer = v.to_bytes(&mut rng).unwrap();
    let v = unlock_pw(&newer, &f.pw_slot).unwrap();
    assert_eq!(v.generation(), 2);
    assert_eq!(&*v.get_item(&f.items[0]).unwrap(), b"item a2");
    assert_eq!(
        v.clocks[&f.items[0]],
        v.clocks[&f.items[0]].clone().normalized()
    );
}

#[test]
fn wrong_password_is_wrong_factor() {
    let f = fixture(&mut TestRng(0));
    let p = ParsedVault::parse(&f.bytes).unwrap();
    assert_eq!(
        p.unlock(&f.pw_slot, &pw("wrong")).err(),
        Some(Error::WrongFactor)
    );
}

#[test]
fn fido2_wrong_secret_or_uv_mode_fails() {
    let f = fixture(&mut TestRng(0));
    let p = ParsedVault::parse(&f.bytes).unwrap();
    // Without UV the authenticator returns a different secret.
    let other = HwKey::new([0x5A; 32]);
    assert_eq!(
        p.unlock(
            &f.fido_slot,
            &Unlock::Password {
                password: PW,
                hw_key: Some(&other)
            }
        )
        .err(),
        Some(Error::WrongFactor)
    );
    assert_eq!(
        p.unlock(&f.fido_slot, &pw(PW)).err(),
        Some(Error::FactorMismatch)
    );
    let hw = HwKey::new([0xA5; 32]);
    assert_eq!(
        p.unlock(
            &f.pw_slot,
            &Unlock::Password {
                password: PW,
                hw_key: Some(&hw)
            }
        )
        .err(),
        Some(Error::FactorMismatch)
    );
}

#[test]
fn flipping_require_uv_in_header_breaks_the_slot() {
    let f = fixture(&mut TestRng(0));
    let p = ParsedVault::parse(&f.bytes).unwrap();
    let mut header = Header {
        vault_id: p.header.vault_id,
        aead: 1,
        slots: p.header.slots.clone(),
    };
    for s in &mut header.slots {
        if let Factor::PasswordFido2 { require_uv, .. } = &mut s.meta.factor {
            *require_uv = false;
        }
    }
    let bytes = rebuild(&header, &p.header_mac, &p.body);
    let hw = HwKey::new([0xA5; 32]);
    let r = ParsedVault::parse(&bytes).unwrap().unlock(
        &f.fido_slot,
        &Unlock::Password {
            password: PW,
            hw_key: Some(&hw),
        },
    );
    assert_eq!(r.err(), Some(Error::CorruptSlot));
}

#[test]
fn injected_slot_is_detected_by_header_mac() {
    let f = fixture(&mut TestRng(0));
    let other = fixture(&mut TestRng(1000));
    let p = ParsedVault::parse(&f.bytes).unwrap();
    let o = ParsedVault::parse(&other.bytes).unwrap();
    let mut header = Header {
        vault_id: p.header.vault_id,
        aead: 1,
        slots: p.header.slots.clone(),
    };
    header.slots.push(o.header.slots[0].clone());
    let bytes = rebuild(&header, &p.header_mac, &p.body);
    assert_eq!(
        unlock_pw(&bytes, &f.pw_slot).err(),
        Some(Error::HeaderTampered)
    );
}

#[test]
fn removed_slot_restored_is_detected_by_header_mac() {
    let mut rng = TestRng(0);
    let f = fixture(&mut rng);
    let mut v = unlock_pw(&f.bytes, &f.pw_slot).unwrap();
    v.remove_slot(&f.fido_slot).unwrap();
    let newer = v.to_bytes(&mut rng).unwrap();
    // Splice the old slot list onto the newer file.
    let old = ParsedVault::parse(&f.bytes).unwrap();
    let new = ParsedVault::parse(&newer).unwrap();
    let header = Header {
        vault_id: old.header.vault_id,
        aead: 1,
        slots: old.header.slots.clone(),
    };
    let bytes = rebuild(&header, &new.header_mac, &new.body);
    assert_eq!(
        unlock_pw(&bytes, &f.pw_slot).err(),
        Some(Error::HeaderTampered)
    );
}

#[test]
fn body_from_another_write_is_rejected() {
    let mut rng = TestRng(0);
    let f = fixture(&mut rng);
    let mut v = unlock_pw(&f.bytes, &f.pw_slot).unwrap();
    v.add_password_slot(&mut rng, Factor::PasswordOnly, COST, "second", None, "")
        .unwrap();
    let newer = v.to_bytes(&mut rng).unwrap();
    let old = ParsedVault::parse(&f.bytes).unwrap();
    let new = ParsedVault::parse(&newer).unwrap();
    let header = Header {
        vault_id: new.header.vault_id,
        aead: 1,
        slots: new.header.slots.clone(),
    };
    let bytes = rebuild(&header, &new.header_mac, &old.body);
    assert_eq!(
        unlock_pw(&bytes, &f.pw_slot).err(),
        Some(Error::CorruptBody)
    );
}

#[test]
fn kdf_bounds_are_enforced_before_running_argon2() {
    let f = fixture(&mut TestRng(0));
    let p = ParsedVault::parse(&f.bytes).unwrap();
    for (m, t, pp) in [
        (u32::MAX, 1, 1),
        (65_536, 1_000_000, 1),
        (65_536, 1, 255),
        (1024, 1, 1),
        // The old 4 GiB / 20-pass ceiling is now refused.
        (4_194_304, 1, 1),
        (65_536, 20, 1),
        (65_536, 1, 16),
        // Each alone is allowed, together they are too much work.
        (1_048_576, 3, 1),
        (524_288, 5, 4),
    ] {
        let mut header = Header {
            vault_id: p.header.vault_id,
            aead: 1,
            slots: p.header.slots.clone(),
        };
        let kdf = header.slots[0].meta.kdf.as_mut().unwrap();
        (kdf.m_kib, kdf.t, kdf.p) = (m, t, pp);
        let bytes = rebuild(&header, &p.header_mac, &p.body);
        assert_eq!(
            unlock_pw(&bytes, &f.pw_slot).err(),
            Some(Error::KdfOutOfBounds)
        );
    }
    let mut v = Vault::new(&mut TestRng(5)).unwrap();
    let r = v.add_password_slot(
        &mut TestRng(6),
        Factor::PasswordOnly,
        KdfCost {
            m_kib: 1024,
            t: 1,
            p: 1,
        },
        PW,
        None,
        "",
    );
    assert_eq!(r.err(), Some(Error::KdfOutOfBounds));

    // The largest settings still accepted (checked without running them).
    for (m, t, pp) in [
        (262_144, 3, 4), // the writer default
        (1_048_576, 2, 8),
        (262_144, 8, 4),
        (65_536, 10, 1),
    ] {
        let params = crate::format::Argon2Params {
            m_kib: m,
            t,
            p: pp,
            salt: [0; 32],
        };
        assert_eq!(params.check_bounds(), Ok(()), "{m} {t} {pp}");
    }
}

#[test]
fn swapped_item_data_is_rejected() {
    let mut rng = TestRng(0);
    let f = fixture(&mut rng);
    let mut v = unlock_pw(&f.bytes, &f.pw_slot).unwrap();
    let (a, b) = (v.items[0].clone(), v.items[1].clone());
    v.items[0].data_nonce = b.data_nonce;
    v.items[0].data_commit = b.data_commit;
    v.items[0].data_ciphertext = b.data_ciphertext.clone();
    assert_eq!(v.get_item(&a.item_id).err(), Some(Error::CorruptItem));
    // Replaying an older version of the same item is rejected too.
    v.items[0] = a.clone();
    v.put_item(&mut rng, &a.item_id, b"edited").unwrap();
    v.items[0].data_nonce = a.data_nonce;
    v.items[0].data_commit = a.data_commit;
    v.items[0].data_ciphertext = a.data_ciphertext;
    assert_eq!(v.get_item(&a.item_id).err(), Some(Error::CorruptItem));
}

#[test]
fn revoke_rotates_key_and_drops_unlisted_slots() {
    let mut rng = TestRng(0);
    let f = fixture(&mut rng);
    let mut v = unlock_pw(&f.bytes, &f.pw_slot).unwrap();
    let removed = v
        .revoke(
            &mut rng,
            &[
                (f.pw_slot, pw(PW)),
                (f.rec_slot, Unlock::Recovery { code: &f.code }),
            ],
        )
        .unwrap();
    assert_eq!(removed, vec![f.fido_slot]);
    assert_eq!(v.slot_label(&f.fido_slot), None);
    let newer = v.to_bytes(&mut rng).unwrap();

    let p = ParsedVault::parse(&newer).unwrap();
    assert_eq!(p.unlock(&f.fido_slot, &pw(PW)).err(), Some(Error::NotFound));
    let v2 = p
        .unlock(&f.rec_slot, &Unlock::Recovery { code: &f.code })
        .unwrap();
    assert_eq!(&*v2.get_item(&f.items[1]).unwrap(), b"item b");

    // The old file is still readable with the revoked factor: inherent, documented.
    let hw = HwKey::new([0xA5; 32]);
    ParsedVault::parse(&f.bytes)
        .unwrap()
        .unlock(
            &f.fido_slot,
            &Unlock::Password {
                password: PW,
                hw_key: Some(&hw),
            },
        )
        .unwrap();
}

#[test]
fn revoke_requires_valid_credentials_and_a_daily_slot() {
    let mut rng = TestRng(0);
    let f = fixture(&mut rng);
    let mut v = unlock_pw(&f.bytes, &f.pw_slot).unwrap();
    assert_eq!(
        v.revoke(&mut rng, &[(f.pw_slot, pw("nope"))]).err(),
        Some(Error::WrongFactor)
    );
    assert_eq!(
        v.revoke(
            &mut rng,
            &[(f.rec_slot, Unlock::Recovery { code: &f.code })]
        )
        .err(),
        Some(Error::LastSlot)
    );
    // Nothing changed after the failed attempts.
    assert_eq!(&*v.get_item(&f.items[0]).unwrap(), b"item a");
}

#[test]
fn check_slot_proves_a_factor_without_changing_anything() {
    let mut rng = TestRng(0);
    let f = fixture(&mut rng);
    let v = unlock_pw(&f.bytes, &f.pw_slot).unwrap();
    let gen_before = v.generation();
    v.check_slot(&f.pw_slot, &pw(PW)).unwrap();
    v.check_slot(&f.rec_slot, &Unlock::Recovery { code: &f.code })
        .unwrap();
    assert_eq!(
        v.check_slot(&f.pw_slot, &pw("nope")).err(),
        Some(Error::WrongFactor)
    );
    // The FIDO2 slot needs the key's secret, not the password alone.
    assert!(v.check_slot(&f.fido_slot, &pw(PW)).is_err());
    assert_eq!(v.check_slot(&[7; 16], &pw(PW)).err(), Some(Error::NotFound));
    assert_eq!(v.generation(), gen_before);
}

/// Review blocker 2: a setting's stamp is not authenticated. A copy from a
/// device that holds the vault key, with a revocation or a registry entry
/// removed or replaced under the highest stamp, must not take them away;
/// signed records merge by what they say (a valid one, then the higher
/// epoch), and a write after the highest stamp must not overflow.
#[test]
fn signed_records_merge_by_content_not_by_stamp() {
    use crate::device::{DeviceKey, StandbyKey};
    use crate::registry::{DeviceRecord, Platform, setting_name};
    use crate::revocation::{Auth, DeviceRevocation, Reason};
    let mut rng = TestRng(0);
    let (_, mut a, mut d) = two_devices(&mut rng);
    let bk = DeviceKey::generate(&mut rng).unwrap();
    let rec = DeviceRecord {
        device_id: 2,
        name: "B".into(),
        platform: Platform::Linux,
        created: 0,
        device_pub: bk.public(),
        standby_pub: StandbyKey::generate(&mut rng).unwrap().public(),
        key_epoch: 0,
        cloud_device: None,
        local_slots: Vec::new(),
        last_seen: 0,
    };
    let reg = setting_name(2);
    let reg_value = rec.sign(&bk).unwrap();
    a.set_setting(&reg, Some(&reg_value)).unwrap();
    let rev = |epoch| DeviceRevocation {
        target: 4,
        target_fp: [4; 32],
        target_standby_fp: [5; 32],
        revoker: 2,
        epoch,
        at: 0,
        reason: Reason::Lost,
        auth: Auth::Hardware,
    };
    let name = rev(1).setting_name();
    let value = rev(2).sign(&bk).unwrap();
    a.set_setting(&name, Some(&value)).unwrap();
    sync(&mut rng, &mut a, &mut d);
    assert_eq!(d.setting(&name), Some(&value[..]));

    // D removes the revocation and replaces the registry entry, both under
    // the highest stamp; and files an older revocation under another name's
    // stamp trick.
    d.set_setting(&name, None).unwrap();
    d.settings.get_mut(&name).unwrap().stamp = u64::MAX;
    d.set_setting(&reg, Some(b"junk")).unwrap();
    d.settings.get_mut(&reg).unwrap().stamp = u64::MAX;
    a.merge(&mut rng, &d, &ByLength).unwrap();
    assert_eq!(a.setting(&name), Some(&value[..]));
    assert_eq!(a.setting(&reg), Some(&reg_value[..]));

    // An older record does not replace a newer one, whatever its stamp; a
    // newer one does.
    let older = rev(1).sign(&bk).unwrap();
    d.set_setting(&name, Some(&older)).unwrap();
    d.settings.get_mut(&name).unwrap().stamp = u64::MAX;
    a.merge(&mut rng, &d, &ByLength).unwrap();
    assert_eq!(a.setting(&name), Some(&value[..]));
    let newer = rev(3).sign(&bk).unwrap();
    d.set_setting(&name, Some(&newer)).unwrap();
    d.settings.get_mut(&name).unwrap().stamp = 0;
    a.merge(&mut rng, &d, &ByLength).unwrap();
    assert_eq!(a.setting(&name), Some(&newer[..]));
    // Both copies end the same.
    sync(&mut rng, &mut a, &mut d);
    assert_eq!(a.setting(&name), d.setting(&name));
    assert_eq!(a.setting(&reg), d.setting(&reg));

    // A write after the highest stamp does not overflow.
    a.settings.get_mut(&reg).unwrap().stamp = u64::MAX;
    a.set_setting(&reg, Some(&reg_value)).unwrap();
}

/// device-management.md 9: a device's registry update and a revocation of
/// it, made at the same time on two devices, merge in either order to a
/// vault that holds both: they are separate settings.
#[test]
fn a_revocation_survives_a_concurrent_registry_update_in_either_order() {
    for order in [false, true] {
        let mut rng = TestRng(0);
        let (_, mut a, mut b) = two_devices(&mut rng);
        a.set_setting("device/0000000000000004", Some(b"seen today"))
            .unwrap();
        b.set_setting(
            "device-revoked/0000000000000004/0000000000000002",
            Some(b"revoked"),
        )
        .unwrap();
        if order {
            sync(&mut rng, &mut a, &mut b);
        } else {
            sync(&mut rng, &mut b, &mut a);
        }
        for v in [&a, &b] {
            assert_eq!(
                v.setting("device-revoked/0000000000000004/0000000000000002"),
                Some(&b"revoked"[..])
            );
            assert_eq!(
                v.setting("device/0000000000000004"),
                Some(&b"seen today"[..])
            );
        }
    }
}

#[test]
fn cannot_remove_last_daily_slot() {
    let mut rng = TestRng(0);
    let f = fixture(&mut rng);
    let mut v = unlock_pw(&f.bytes, &f.pw_slot).unwrap();
    v.remove_slot(&f.fido_slot).unwrap();
    assert_eq!(v.remove_slot(&f.pw_slot).err(), Some(Error::LastSlot));
    v.remove_slot(&f.rec_slot).unwrap();
}

#[test]
fn generation_increments_on_every_write() {
    let mut rng = TestRng(0);
    let f = fixture(&mut rng);
    let mut v = unlock_pw(&f.bytes, &f.pw_slot).unwrap();
    let b2 = v.to_bytes(&mut rng).unwrap();
    assert_eq!(unlock_pw(&b2, &f.pw_slot).unwrap().generation(), 2);
}

#[test]
fn password_is_nfc_normalized() {
    let mut rng = TestRng(0);
    let mut v = Vault::new(&mut rng).unwrap();
    let composed = "caf\u{e9}";
    let decomposed = "cafe\u{301}";
    let slot = v
        .add_password_slot(&mut rng, Factor::PasswordOnly, COST, composed, None, "")
        .unwrap();
    let bytes = v.to_bytes(&mut rng).unwrap();
    ParsedVault::parse(&bytes)
        .unwrap()
        .unlock(&slot, &pw(decomposed))
        .unwrap();
}

#[test]
fn recovery_code_format_and_typos() {
    let f = fixture(&mut TestRng(0));
    assert_eq!(f.code.len(), 58 + 9);
    assert!(f.code.split('-').all(|g| g.len() <= 6));
    let p = ParsedVault::parse(&f.bytes).unwrap();
    let relaxed = f.code.replace('-', " ").to_lowercase();
    p.unlock(&f.rec_slot, &Unlock::Recovery { code: &relaxed })
        .unwrap();

    let mut typo: Vec<char> = f.code.chars().collect();
    typo[3] = if typo[3] == 'A' { 'B' } else { 'A' };
    let typo: String = typo.into_iter().collect();
    assert_eq!(
        p.unlock(&f.rec_slot, &Unlock::Recovery { code: &typo })
            .err(),
        Some(Error::BadRecoveryCode)
    );
    assert_eq!(
        p.unlock(
            &f.rec_slot,
            &Unlock::Recovery {
                code: &f.code[..20]
            }
        )
        .err(),
        Some(Error::BadRecoveryCode)
    );
    assert_eq!(
        p.unlock(&f.rec_slot, &pw(PW)).err(),
        Some(Error::FactorMismatch)
    );
}

#[test]
fn outer_layout_is_strict() {
    let f = fixture(&mut TestRng(0));
    let mut b = f.bytes.clone();
    b.push(0);
    assert_eq!(ParsedVault::parse(&b).err(), Some(Error::Malformed));
    assert_eq!(
        ParsedVault::parse(&f.bytes[..f.bytes.len() - 1]).err(),
        Some(Error::Malformed)
    );
    let mut b = f.bytes.clone();
    b[8] = 2;
    assert_eq!(ParsedVault::parse(&b).err(), Some(Error::Unsupported));
    let mut b = f.bytes.clone();
    b[0] ^= 1;
    assert_eq!(ParsedVault::parse(&b).err(), Some(Error::Malformed));
    assert_eq!(ParsedVault::parse(&[]).err(), Some(Error::Malformed));
}

#[test]
fn reserved_factor_slots_are_rejected() {
    let mut v = Vault::new(&mut TestRng(0)).unwrap();
    for f in [
        Factor::Recovery,
        Factor::PasswordDevice,
        Factor::RecipientHybrid {
            member: [0; 32],
            encapsulated: vec![0; crate::xwing::CIPHERTEXT_LEN],
        },
    ] {
        let r = v.add_password_slot(&mut TestRng(1), f, COST, PW, None, "");
        assert_eq!(r.err(), Some(Error::FactorMismatch));
    }
}

#[test]
fn writing_requires_a_daily_slot() {
    let mut rng = TestRng(0);
    let mut v = Vault::new(&mut rng).unwrap();
    v.add_recovery_slot(&mut rng, "").unwrap();
    assert_eq!(v.to_bytes(&mut rng).err(), Some(Error::LastSlot));
}

mod props {
    use super::*;
    use proptest::prelude::*;
    use std::sync::OnceLock;

    fn sample() -> &'static Fixture {
        static F: OnceLock<Fixture> = OnceLock::new();
        F.get_or_init(|| fixture(&mut TestRng(0)))
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(256))]

        #[test]
        fn parse_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..4096)) {
            let _ = ParsedVault::parse(&bytes);
        }

        #[test]
        fn any_single_byte_flip_is_rejected(pos in any::<proptest::sample::Index>(), bit in 0u8..8) {
            let f = sample();
            let mut b = f.bytes.clone();
            let i = pos.index(b.len());
            b[i] ^= 1 << bit;
            // Must fail; a flip in a KDF parameter may also legitimately fail on bounds.
            prop_assert!(unlock_pw(&b, &f.pw_slot).is_err());
        }
    }
}

// ---- Merging (section 5.1) ----

/// Ranks by length; keeps a losing edit with " (conflict)" appended.
struct ByLength;

impl Resolve for ByLength {
    fn rank(&self, data: &[u8]) -> i64 {
        data.len() as i64
    }
    fn conflict_copy(&self, data: &[u8]) -> crate::SecretVec {
        crate::SecretVec::from_slice(&[data, b" (conflict)"].concat())
    }
}

/// Two devices holding the fixture vault.
fn two_devices(rng: &mut TestRng) -> (Fixture, Vault, Vault) {
    let f = fixture(rng);
    let mut a = unlock_pw(&f.bytes, &f.pw_slot).unwrap();
    let mut b = unlock_pw(&f.bytes, &f.pw_slot).unwrap();
    a.set_device(1);
    b.set_device(2);
    (f, a, b)
}

/// What a device would see after writing its copy and reopening the other's
/// file, both ways round.
fn sync(rng: &mut TestRng, a: &mut Vault, b: &mut Vault) -> (MergeReport, MergeReport) {
    let b_file = b.to_bytes(rng).unwrap();
    let theirs = ParsedVault::parse(&b_file).unwrap().open_with(a).unwrap();
    let ra = a.merge(rng, &theirs, &ByLength).unwrap();
    let a_file = a.to_bytes(rng).unwrap();
    let theirs = ParsedVault::parse(&a_file).unwrap().open_with(b).unwrap();
    let rb = b.merge(rng, &theirs, &ByLength).unwrap();
    (ra, rb)
}

/// Every item's data, sorted, to compare two copies.
fn contents(v: &Vault) -> Vec<(ItemId, Vec<u8>)> {
    let mut out: Vec<_> = v
        .item_ids()
        .map(|id| (*id, v.get_item(id).unwrap().to_vec()))
        .collect();
    out.sort();
    out
}

#[test]
fn merge_takes_both_sides_edits() {
    let mut rng = TestRng(0);
    let (f, mut a, mut b) = two_devices(&mut rng);
    let x = a.new_item_id(&mut rng).unwrap();
    a.put_item(&mut rng, &x, b"new on a").unwrap();
    b.put_item(&mut rng, &f.items[0], b"edited on b").unwrap();

    let (ra, rb) = sync(&mut rng, &mut a, &mut b);
    assert_eq!((ra.added, ra.updated, ra.conflicts), (0, 1, 0));
    assert!(ra.other_behind);
    assert_eq!((rb.added, rb.updated), (1, 0));
    assert!(!rb.other_behind);
    assert_eq!(contents(&a), contents(&b));
    assert_eq!(&*a.get_item(&f.items[0]).unwrap(), b"edited on b");
    assert_eq!(&*b.get_item(&x).unwrap(), b"new on a");

    // Idempotent: nothing left to do.
    let (ra, rb) = sync(&mut rng, &mut a, &mut b);
    assert!(!ra.changed() && !ra.other_behind);
    assert!(!rb.changed() && !rb.other_behind);
}

#[test]
fn concurrent_edits_keep_both_and_converge() {
    let mut rng = TestRng(0);
    let (f, mut a, mut b) = two_devices(&mut rng);
    a.put_item(&mut rng, &f.items[0], b"short").unwrap();
    b.put_item(&mut rng, &f.items[0], b"much longer").unwrap();

    let (ra, rb) = sync(&mut rng, &mut a, &mut b);
    assert_eq!((ra.updated, ra.conflicts), (1, 1));
    assert_eq!((rb.added, rb.conflicts), (1, 0));
    assert_eq!(contents(&a), contents(&b));
    let all = contents(&a);
    assert_eq!(all.len(), 3);
    assert_eq!(&*a.get_item(&f.items[0]).unwrap(), b"much longer");
    assert!(all.iter().any(|(_, d)| d == b"short (conflict)"));

    // Both devices resolving the same conflict on their own make the same copy.
    let mut rng = TestRng(0);
    let (f, mut a, mut b) = two_devices(&mut rng);
    a.put_item(&mut rng, &f.items[0], b"short").unwrap();
    b.put_item(&mut rng, &f.items[0], b"much longer").unwrap();
    let a_file = a.to_bytes(&mut rng).unwrap();
    let b_file = b.to_bytes(&mut rng).unwrap();
    let from_b = ParsedVault::parse(&b_file).unwrap().open_with(&a).unwrap();
    let from_a = ParsedVault::parse(&a_file).unwrap().open_with(&b).unwrap();
    a.merge(&mut rng, &from_b, &ByLength).unwrap();
    b.merge(&mut rng, &from_a, &ByLength).unwrap();
    assert_eq!(contents(&a), contents(&b));
    let (ra, _) = sync(&mut rng, &mut a, &mut b);
    assert!(!ra.changed());
}

#[test]
fn deletes_win_over_old_copies_and_lose_to_edits() {
    let mut rng = TestRng(0);
    let (f, mut a, mut b) = two_devices(&mut rng);
    let stale = unlock_pw(&f.bytes, &f.pw_slot).unwrap();
    a.remove_item(&f.items[0]).unwrap();
    a.remove_item(&f.items[1]).unwrap();
    b.put_item(&mut rng, &f.items[0], b"edited while deleted")
        .unwrap();

    let (ra, rb) = sync(&mut rng, &mut a, &mut b);
    assert_eq!(ra.added, 1);
    assert_eq!(rb.deleted, 1);
    assert_eq!(contents(&a), contents(&b));
    assert_eq!(a.item_ids().collect::<Vec<_>>(), vec![&f.items[0]]);

    // A copy from before the delete cannot bring item b back.
    let r = a.merge(&mut rng, &stale, &ByLength).unwrap();
    assert!(!r.changed());
    assert!(r.other_behind);
    assert_eq!(a.item_ids().count(), 1);

    // Deleting again after the edit was seen does delete it everywhere.
    a.remove_item(&f.items[0]).unwrap();
    let (_, rb) = sync(&mut rng, &mut a, &mut b);
    assert_eq!(rb.deleted, 1);
    assert_eq!(b.item_ids().count(), 0);
}

#[test]
fn merge_carries_slot_changes() {
    let mut rng = TestRng(0);
    let (f, mut a, mut b) = two_devices(&mut rng);
    let (new_slot, _) = a.add_recovery_slot(&mut rng, "second paper").unwrap();
    b.remove_slot(&f.fido_slot).unwrap();

    let (ra, rb) = sync(&mut rng, &mut a, &mut b);
    assert_eq!((ra.slots_added, ra.slots_removed), (0, 1));
    assert_eq!((rb.slots_added, rb.slots_removed), (1, 0));
    for v in [&a, &b] {
        let ids: Vec<_> = v.slots().map(|m| m.id).collect();
        assert!(ids.contains(&new_slot) && !ids.contains(&f.fido_slot));
        assert_eq!(v.slot_label(&new_slot), Some("second paper"));
    }
    // A stale copy cannot bring the removed slot back.
    let stale = unlock_pw(&f.bytes, &f.pw_slot).unwrap();
    a.merge(&mut rng, &stale, &ByLength).unwrap();
    assert!(!a.slots().any(|m| m.id == f.fido_slot));
}

#[test]
fn revoke_on_one_device_wins_the_key() {
    let mut rng = TestRng(0);
    let (f, mut a, mut b) = two_devices(&mut rng);
    a.revoke(
        &mut rng,
        &[
            (f.pw_slot, pw(PW)),
            (f.rec_slot, Unlock::Recovery { code: &f.code }),
        ],
    )
    .unwrap();
    let y = b.new_item_id(&mut rng).unwrap();
    b.put_item(&mut rng, &y, b"new on b").unwrap();

    let a_file = a.to_bytes(&mut rng).unwrap();
    let parsed = ParsedVault::parse(&a_file).unwrap();
    assert_eq!(parsed.open_with(&b).err(), Some(Error::DifferentKey));
    // b unlocks a's copy with the password instead.
    let mut theirs = parsed.unlock(&f.pw_slot, &pw(PW)).unwrap();
    theirs.set_device(2);
    let r = b.merge(&mut rng, &theirs, &ByLength).unwrap();
    assert!(r.rekeyed);
    assert_eq!(r.slots_dropped, vec![f.fido_slot]);
    assert!(r.other_behind);

    // b's file now opens only with the kept factors, under a's key.
    let b_file = b.to_bytes(&mut rng).unwrap();
    let p = ParsedVault::parse(&b_file).unwrap();
    assert_eq!(p.unlock(&f.fido_slot, &pw(PW)).err(), Some(Error::NotFound));
    let mut back = p.open_with(&a).unwrap();
    assert_eq!(&*back.get_item(&y).unwrap(), b"new on b");
    // a merges b's file without changing its key.
    let r = a.merge(&mut rng, &back, &ByLength).unwrap();
    assert!(!r.rekeyed);
    assert_eq!(r.added, 1);
    assert_eq!(contents(&a), contents(&back));
    // and the reverse direction is a no-op for b.
    let r = back.merge(&mut rng, &a, &ByLength).unwrap();
    assert!(!r.changed() && !r.other_behind);
}

#[test]
fn merge_refuses_another_vault() {
    let mut rng = TestRng(0);
    let f = fixture(&mut rng);
    let mut a = unlock_pw(&f.bytes, &f.pw_slot).unwrap();
    let mut other = Vault::new(&mut rng).unwrap();
    other
        .add_password_slot(&mut rng, Factor::PasswordOnly, COST, PW, None, "")
        .unwrap();
    assert_eq!(
        a.merge(&mut rng, &other, &ByLength).err(),
        Some(Error::DifferentVault)
    );
    let bytes = other.to_bytes(&mut rng).unwrap();
    assert_eq!(
        ParsedVault::parse(&bytes).unwrap().open_with(&a).err(),
        Some(Error::DifferentVault)
    );
}

mod merge_props {
    use super::*;
    use proptest::prelude::*;

    #[derive(Debug, Clone)]
    enum Op {
        Put(usize, usize, u8),
        Delete(usize, usize),
        Sync(usize, usize),
    }

    fn op() -> impl Strategy<Value = Op> {
        prop_oneof![
            (0..3usize, 0..4usize, any::<u8>()).prop_map(|(d, i, v)| Op::Put(d, i, v)),
            (0..3usize, 0..4usize).prop_map(|(d, i)| Op::Delete(d, i)),
            (0..3usize, 0..3usize).prop_map(|(a, b)| Op::Sync(a, b)),
        ]
    }

    /// Reopen a device's own file: a cheap stand-in for cloning a vault.
    fn copy(rng: &mut TestRng, v: &mut Vault) -> Vault {
        let bytes = v.to_bytes(rng).unwrap();
        ParsedVault::parse(&bytes).unwrap().open_with(v).unwrap()
    }

    fn pull(rng: &mut TestRng, devs: &mut [Vault], to: usize, from: usize) {
        if to == from {
            return;
        }
        let theirs = copy(rng, &mut devs[from]);
        devs[to].merge(rng, &theirs, &ByLength).unwrap();
    }

    fn run(ops: Vec<Op>) -> Result<(), String> {
        let mut rng = TestRng(0);
        let mut base = Vault::new(&mut rng).unwrap();
        base.add_password_slot(&mut rng, Factor::PasswordOnly, COST, PW, None, "")
            .unwrap();
        let ids: Vec<ItemId> = (0..4)
            .map(|_| base.new_item_id(&mut rng).unwrap())
            .collect();
        let mut devs: Vec<Vault> = (0..3)
            .map(|d| {
                let mut v = copy(&mut rng, &mut base);
                v.set_device(d as u64 + 1);
                v
            })
            .collect();
        for op in ops {
            match op {
                Op::Put(d, i, v) => devs[d]
                    .put_item(&mut rng, &ids[i], &vec![v; 1 + v as usize % 5])
                    .unwrap(),
                Op::Delete(d, i) => {
                    let _ = devs[d].remove_item(&ids[i]);
                }
                Op::Sync(a, b) => pull(&mut rng, &mut devs, a, b),
            }
        }
        for _ in 0..2 {
            for a in 0..3 {
                for b in 0..3 {
                    pull(&mut rng, &mut devs, a, b);
                }
            }
        }
        let first = contents(&devs[0]);
        for d in &devs[1..] {
            if contents(d) != first {
                return Err(format!("{:?} vs {:?}", contents(d), first));
            }
        }
        Ok(())
    }

    #[test]
    fn three_way_conflict_copies_converge() {
        run(vec![
            Op::Put(2, 2, 89),
            Op::Sync(0, 2),
            Op::Put(1, 2, 0),
            Op::Sync(2, 1),
            Op::Put(0, 2, 90),
            Op::Sync(2, 0),
        ])
        .unwrap();
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]

        /// However edits, deletes and partial syncs interleave, devices that
        /// finally exchange copies hold the same items.
        #[test]
        fn devices_converge(ops in proptest::collection::vec(op(), 0..24)) {
            let mut rng = TestRng(0);
            let mut base = Vault::new(&mut rng).unwrap();
            base.add_password_slot(&mut rng, Factor::PasswordOnly, COST, PW, None, "").unwrap();
            let ids: Vec<ItemId> = (0..4).map(|_| base.new_item_id(&mut rng).unwrap()).collect();
            let mut devs: Vec<Vault> = (0..3)
                .map(|d| {
                    let mut v = copy(&mut rng, &mut base);
                    v.set_device(d as u64 + 1);
                    v
                })
                .collect();
            for op in ops {
                match op {
                    Op::Put(d, i, v) => devs[d].put_item(&mut rng, &ids[i], &vec![v; 1 + v as usize % 5]).unwrap(),
                    Op::Delete(d, i) => { let _ = devs[d].remove_item(&ids[i]); }
                    Op::Sync(a, b) => pull(&mut rng, &mut devs, a, b),
                }
            }
            for _ in 0..2 {
                for a in 0..3 {
                    for b in 0..3 {
                        pull(&mut rng, &mut devs, a, b);
                    }
                }
            }
            let first = contents(&devs[0]);
            for d in &devs[1..] {
                prop_assert_eq!(&contents(d), &first);
            }
            // Nothing left to exchange.
            let theirs = copy(&mut rng, &mut devs[1]);
            let r = devs[0].merge(&mut rng, &theirs, &ByLength).unwrap();
            prop_assert!(!r.changed() && !r.other_behind);
        }
    }
}

#[test]
fn parked_key_resumes_only_with_its_wrap_key_and_vault_key() {
    let mut rng = TestRng(0);
    let f = fixture(&mut rng);
    let mut v = unlock_pw(&f.bytes, &f.pw_slot).unwrap();
    let wrap = HwKey::new([0x5A; 32]);
    let parked = v.park(&wrap, &mut rng).unwrap();
    let p = ParsedVault::parse(&f.bytes).unwrap();
    let back = p.resume(&parked, &wrap).unwrap();
    assert_eq!(&*back.get_item(&f.items[0]).unwrap(), b"item a");
    assert_eq!(
        p.resume(&parked, &HwKey::new([0x5B; 32])).err(),
        Some(Error::WrongFactor)
    );

    // Another vault, and the same vault after its key was rotated, refuse it.
    let other = fixture(&mut TestRng(99));
    let q = ParsedVault::parse(&other.bytes).unwrap();
    assert_eq!(q.resume(&parked, &wrap).err(), Some(Error::DifferentVault));
    v.revoke(&mut rng, &[(f.pw_slot, pw(PW))]).unwrap();
    let rotated = v.to_bytes(&mut rng).unwrap();
    let r = ParsedVault::parse(&rotated).unwrap();
    assert_eq!(r.resume(&parked, &wrap).err(), Some(Error::DifferentKey));
}

#[test]
fn parked_key_round_trips_through_bytes() {
    let mut rng = TestRng(0);
    let f = fixture(&mut rng);
    let v = unlock_pw(&f.bytes, &f.pw_slot).unwrap();
    let wrap = HwKey::new([0x5A; 32]);
    let bytes = v.park(&wrap, &mut rng).unwrap().to_bytes();
    let parked = ParkedKey::from_bytes(&bytes).unwrap();
    assert_eq!(parked.vault_id(), v.vault_id());
    let p = ParsedVault::parse(&f.bytes).unwrap();
    let back = p.resume(&parked, &wrap).unwrap();
    assert_eq!(&*back.get_item(&f.items[0]).unwrap(), b"item a");

    // Truncated, padded or retagged bytes are refused before any crypto.
    assert!(ParkedKey::from_bytes(&bytes[..bytes.len() - 1]).is_err());
    assert!(ParkedKey::from_bytes(&[bytes.as_slice(), &[0]].concat()).is_err());
    let mut bad = bytes.clone();
    bad[0] ^= 1;
    assert!(ParkedKey::from_bytes(&bad).is_err());
    // A flipped ciphertext bit fails to open.
    let mut flipped = bytes;
    let last = flipped.len() - 1;
    flipped[last] ^= 1;
    let parked = ParkedKey::from_bytes(&flipped).unwrap();
    assert_eq!(p.resume(&parked, &wrap).err(), Some(Error::WrongFactor));
}

// ---- Retired keys: an old copy cannot undo a revoke (section 5.1) ----

/// An attacker holding the old file and a since-revoked recovery code writes a
/// copy under the old key with an inflated epoch and a slot of their own.
#[test]
fn old_key_copy_cannot_undo_a_revoke() {
    let mut rng = TestRng(4242);
    let f = fixture(&mut rng);
    let mut evil = ParsedVault::parse(&f.bytes)
        .unwrap()
        .unlock(&f.rec_slot, &Unlock::Recovery { code: &f.code })
        .unwrap();
    let mut user = unlock_pw(&f.bytes, &f.pw_slot).unwrap();
    user.set_device(1);
    user.revoke(&mut rng, &[(f.pw_slot, pw(PW))]).unwrap();
    let before = contents(&user);
    let slots_before = user.slots().count();
    evil.add_password_slot(
        &mut rng,
        Factor::PasswordOnly,
        COST,
        "attacker-pass-1",
        None,
        "",
    )
    .unwrap();
    evil.key_epoch = 1_000;
    let evil_bytes = evil.to_bytes(&mut rng).unwrap();
    let parsed = ParsedVault::parse(&evil_bytes).unwrap();
    assert!(matches!(parsed.open_with(&user), Err(Error::DifferentKey)));
    let theirs = parsed.unlock(&f.pw_slot, &pw(PW)).unwrap();
    assert_eq!(
        user.merge(&mut rng, &theirs, &ByLength).unwrap_err(),
        Error::RetiredKey
    );
    assert_eq!(user.slots().count(), slots_before);
    assert_eq!(contents(&user), before);
}

/// A device that was offline during a revoke still takes the new key from the
/// device that revoked, because that copy says it retired the old one.
#[test]
fn revoke_still_reaches_an_offline_device() {
    let mut rng = TestRng(77);
    let (f, mut a, mut b) = two_devices(&mut rng);
    a.revoke(&mut rng, &[(f.pw_slot, pw(PW))]).unwrap();
    let a_file = a.to_bytes(&mut rng).unwrap();
    let parsed = ParsedVault::parse(&a_file).unwrap();
    let theirs = parsed.unlock(&f.pw_slot, &pw(PW)).unwrap();
    let r = b.merge(&mut rng, &theirs, &ByLength).unwrap();
    assert!(r.rekeyed);
    assert_eq!(b.slots().count(), a.slots().count());
    // And now b refuses the pre-revoke file.
    let old = ParsedVault::parse(&f.bytes)
        .unwrap()
        .unlock(&f.pw_slot, &pw(PW))
        .unwrap();
    assert_eq!(
        b.merge(&mut rng, &old, &ByLength).unwrap_err(),
        Error::RetiredKey
    );
}

/// Bodies written before retired keys still open, and the next write adds the field.
#[test]
fn body_without_retired_keys_still_opens() {
    let mut rng = TestRng(5);
    let f = fixture(&mut rng);
    let mut v = unlock_pw(&f.bytes, &f.pw_slot).unwrap();
    assert!(v.retired_keys.is_empty());
    v.revoke(&mut rng, &[(f.pw_slot, pw(PW))]).unwrap();
    let bytes = v.to_bytes(&mut rng).unwrap();
    let again = unlock_pw(&bytes, &f.pw_slot).unwrap();
    assert_eq!(again.retired_keys.len(), 1);
}

#[test]
fn edits_and_revokes_use_fresh_item_keys() {
    let mut rng = TestRng(0);
    let f = fixture(&mut rng);
    let mut v = unlock_pw(&f.bytes, &f.pw_slot).unwrap();
    let id = f.items[0];
    let key_of = |v: &Vault| {
        let rec = v.items.iter().find(|r| r.item_id == id).unwrap();
        v.unwrap_item_key(rec).unwrap().as_bytes().to_vec()
    };
    let k0 = key_of(&v);
    v.put_item(&mut rng, &id, b"edited").unwrap();
    let k1 = key_of(&v);
    assert_ne!(k0, k1, "an edit must not reuse the item key");

    v.revoke(&mut rng, &[(f.pw_slot, pw(PW))]).unwrap();
    let k2 = key_of(&v);
    assert_ne!(k1, k2, "a revoke must not keep the item keys");
    assert_eq!(&*v.get_item(&id).unwrap(), b"edited");
    assert_eq!(&*v.get_item(&f.items[1]).unwrap(), b"item b");

    // Someone who kept the old item key cannot read the item as it is now.
    v.put_item(&mut rng, &id, b"after revoke").unwrap();
    let rec = v.items.iter().find(|r| r.item_id == id).unwrap();
    let old = crate::secret::Key::from_bytes(k1.clone().try_into().unwrap());
    assert!(
        crypto::open(
            &old,
            &rec.data_nonce,
            &rec.data_commit,
            &rec.data_ciphertext,
            &crate::vault::item_data_aad(&v.vault_id, &id, rec.version),
        )
        .is_err()
    );
}

// ---- Settings (section 5.2) ----

#[test]
fn settings_round_trip_and_merge() {
    let mut rng = TestRng(0);
    let (f, mut a, mut b) = two_devices(&mut rng);
    assert_eq!(a.setting("cloud"), None);
    a.set_setting("cloud", Some(b"server one")).unwrap();
    let reopened = unlock_pw(&a.to_bytes(&mut rng).unwrap(), &f.pw_slot).unwrap();
    assert_eq!(reopened.setting("cloud"), Some(&b"server one"[..]));

    // The other device learns it, and a later change wins everywhere.
    let (ra, rb) = sync(&mut rng, &mut a, &mut b);
    assert_eq!((ra.settings_updated, rb.settings_updated), (0, 1));
    assert!(ra.other_behind && !rb.other_behind);
    b.set_setting("cloud", Some(b"server two")).unwrap();
    let (ra, _) = sync(&mut rng, &mut a, &mut b);
    assert_eq!(ra.settings_updated, 1);
    assert_eq!(a.setting("cloud"), Some(&b"server two"[..]));

    // Changes at the same time settle on the same value on both devices.
    a.set_setting("cloud", Some(b"from a")).unwrap();
    b.set_setting("cloud", Some(b"from b")).unwrap();
    sync(&mut rng, &mut a, &mut b);
    assert_eq!(a.setting("cloud"), b.setting("cloud"));
    assert_eq!(a.setting("cloud"), Some(&b"from b"[..]));

    // A removal sticks: an old copy cannot bring the setting back.
    let old = ParsedVault::parse(&a.to_bytes(&mut rng).unwrap())
        .unwrap()
        .open_with(&a)
        .unwrap();
    a.set_setting("cloud", None).unwrap();
    assert_eq!(a.setting("cloud"), None);
    let r = a.merge(&mut rng, &old, &ByLength).unwrap();
    assert!(!r.changed() && r.other_behind);
    assert_eq!(a.setting("cloud"), None);
    let (_, rb) = sync(&mut rng, &mut a, &mut b);
    assert_eq!(rb.settings_updated, 1);
    assert_eq!(b.setting("cloud"), None);
}

#[test]
fn settings_refuse_bad_names_and_values() {
    let mut rng = TestRng(0);
    let (_, mut a, _) = two_devices(&mut rng);
    assert_eq!(a.set_setting("", Some(b"x")), Err(Error::BadSetting));
    let long = "n".repeat(65);
    assert_eq!(a.set_setting(&long, Some(b"x")), Err(Error::BadSetting));
    let big = vec![0u8; 16 * 1024 + 1];
    assert_eq!(a.set_setting("cloud", Some(&big)), Err(Error::BadSetting));
}

#[test]
fn bodies_without_settings_stay_readable_by_older_versions() {
    use crate::vault::BodyV3;
    let mut rng = TestRng(0);
    let (_, mut a, _) = two_devices(&mut rng);
    // No settings: exactly the body earlier versions read ("body v3").
    assert!(format::decode_canonical::<BodyV3>(&a.encode_body()).is_ok());
    a.set_setting("cloud", Some(b"x")).unwrap();
    assert!(format::decode_canonical::<BodyV3>(&a.encode_body()).is_err());
    // A removal is still recorded, so the newer body stays.
    a.set_setting("cloud", None).unwrap();
    assert!(format::decode_canonical::<BodyV3>(&a.encode_body()).is_err());
}

mod collections {
    use super::*;
    use crate::collection::opens;
    use crate::identity::Identity;

    fn people() -> (Identity, Identity, Identity) {
        (
            Identity::from_seed([11; 32]),
            Identity::from_seed([12; 32]),
            Identity::from_seed([13; 32]),
        )
    }

    fn reopen(bytes: &[u8], who: &Identity) -> Result<Vault, Error> {
        let v = ParsedVault::parse(bytes)?.unlock_member(who)?;
        v.collection()?;
        Ok(v)
    }

    #[test]
    fn owner_adds_and_members_open() {
        let mut rng = TestRng(100);
        let (alex, sam, _) = people();
        let mut v = Vault::new_collection(&mut rng, &alex, "Alex", "Family").unwrap();
        v.add_member(&mut rng, &alex, "Sam", &sam.public()).unwrap();
        let id = v.new_item_id(&mut rng).unwrap();
        v.put_item(&mut rng, &id, b"wifi password").unwrap();
        let bytes = v.to_bytes(&mut rng).unwrap();

        let s = reopen(&bytes, &sam).unwrap();
        assert_eq!(&*s.get_item(&id).unwrap(), b"wifi password");
        let c = s.collection().unwrap();
        assert_eq!(c.name, "Family");
        assert_eq!(c.owner, alex.public().fingerprint());
        assert_eq!(
            c.members
                .iter()
                .map(|m| m.name.as_str())
                .collect::<Vec<_>>(),
            ["Alex", "Sam"]
        );
        assert!(
            ParsedVault::parse(&bytes)
                .unwrap()
                .has_member(&sam.public().fingerprint())
        );
        assert_eq!(
            v.add_member(&mut rng, &alex, "Sam again", &sam.public())
                .err(),
            Some(Error::AlreadyMember)
        );
    }

    #[test]
    fn only_the_owner_changes_members() {
        let mut rng = TestRng(200);
        let (alex, sam, eve) = people();
        let mut v = Vault::new_collection(&mut rng, &alex, "Alex", "Family").unwrap();
        v.add_member(&mut rng, &alex, "Sam", &sam.public()).unwrap();
        let bytes = v.to_bytes(&mut rng).unwrap();
        let mut s = reopen(&bytes, &sam).unwrap();
        assert_eq!(
            s.add_member(&mut rng, &sam, "Eve", &eve.public()).err(),
            Some(Error::NotOwner)
        );
        assert_eq!(
            s.remove_member(&mut rng, &sam, &alex.public().fingerprint())
                .err(),
            Some(Error::NotOwner)
        );
        assert_eq!(
            s.rename_collection(&sam, "Mine").err(),
            Some(Error::NotOwner)
        );

        // Sam adds a slot for Eve behind the owner's back: every reader
        // refuses the file, and Eve's slot is not trusted.
        s.push_member_slot_for_test(&mut rng, &eve.public());
        let forged = s.to_bytes(&mut rng).unwrap();
        assert_eq!(
            reopen(&forged, &alex).err(),
            Some(Error::MembershipNotSigned)
        );
        assert_eq!(
            reopen(&forged, &sam).err(),
            Some(Error::MembershipNotSigned)
        );

        // Sam signs a member list of their own: refused too.
        let mut s = reopen(&bytes, &sam).unwrap();
        s.sign_as_for_test(&sam);
        let forged = s.to_bytes(&mut rng).unwrap();
        let opened = ParsedVault::parse(&forged)
            .unwrap()
            .unlock_member(&alex)
            .unwrap();
        assert_eq!(
            opened
                .collection_owned_by(&alex.public().fingerprint())
                .err(),
            Some(Error::MembershipNotSigned)
        );
    }

    #[test]
    fn removing_rotates_the_key() {
        let mut rng = TestRng(300);
        let (alex, sam, kim) = people();
        let mut v = Vault::new_collection(&mut rng, &alex, "Alex", "Family").unwrap();
        v.add_member(&mut rng, &alex, "Sam", &sam.public()).unwrap();
        v.add_member(&mut rng, &alex, "Kim", &kim.public()).unwrap();
        let id = v.new_item_id(&mut rng).unwrap();
        v.put_item(&mut rng, &id, b"door code").unwrap();
        let before = v.to_bytes(&mut rng).unwrap();
        let old_sam = reopen(&before, &sam).unwrap();

        v.remove_member(&mut rng, &alex, &sam.public().fingerprint())
            .unwrap();
        v.put_item(&mut rng, &id, b"new door code").unwrap();
        let after = v.to_bytes(&mut rng).unwrap();

        assert_eq!(reopen(&after, &sam).err(), Some(Error::NotFound));
        assert!(!opens(&v, &sam));
        let k = reopen(&after, &kim).unwrap();
        assert_eq!(&*k.get_item(&id).unwrap(), b"new door code");
        assert_eq!(k.collection().unwrap().members.len(), 2);
        // Sam's old key no longer opens the new file.
        assert!(
            ParsedVault::parse(&after)
                .unwrap()
                .open_with(&old_sam)
                .is_err()
        );
        // A copy under Sam's old key is refused as old.
        let mut k = k;
        assert_eq!(
            k.merge(&mut rng, &old_sam, &ByLength).err(),
            Some(Error::RetiredKey)
        );
        assert_eq!(
            v.remove_member(&mut rng, &alex, &alex.public().fingerprint())
                .err(),
            Some(Error::LastSlot)
        );
    }

    /// device-management.md 4.2 step 6: after one of the owner's devices is
    /// revoked, the key changes, every member keeps access, and copies under
    /// the old key are refused.
    #[test]
    fn rotating_keeps_every_member_and_retires_the_old_key() {
        let mut rng = TestRng(301);
        let (alex, sam, _) = people();
        let mut v = Vault::new_collection(&mut rng, &alex, "Alex", "Family").unwrap();
        v.add_member(&mut rng, &alex, "Sam", &sam.public()).unwrap();
        let id = v.new_item_id(&mut rng).unwrap();
        v.put_item(&mut rng, &id, b"door code").unwrap();
        let before = v.to_bytes(&mut rng).unwrap();
        let old = reopen(&before, &alex).unwrap();
        let epoch = v.collection().unwrap().epoch;

        v.rotate_collection_key(&mut rng, &alex).unwrap();
        let after = v.to_bytes(&mut rng).unwrap();
        for who in [&alex, &sam] {
            let r = reopen(&after, who).unwrap();
            assert_eq!(&*r.get_item(&id).unwrap(), b"door code");
            assert_eq!(r.collection().unwrap().members.len(), 2);
            assert_eq!(r.collection().unwrap().epoch, epoch + 1);
        }
        assert!(ParsedVault::parse(&after).unwrap().open_with(&old).is_err());
        let mut s = reopen(&after, &sam).unwrap();
        assert_eq!(
            s.merge(&mut rng, &old, &ByLength).err(),
            Some(Error::RetiredKey)
        );
        // Only the owner rotates.
        assert_eq!(
            s.rotate_collection_key(&mut rng, &sam).err(),
            Some(Error::NotOwner)
        );
    }

    #[test]
    fn members_edit_and_merge() {
        let mut rng = TestRng(400);
        let (alex, sam, _) = people();
        let mut v = Vault::new_collection(&mut rng, &alex, "Alex", "Family").unwrap();
        v.set_device(1);
        v.add_member(&mut rng, &alex, "Sam", &sam.public()).unwrap();
        let bytes = v.to_bytes(&mut rng).unwrap();
        let mut s = reopen(&bytes, &sam).unwrap();
        s.set_device(2);
        let a = v.new_item_id(&mut rng).unwrap();
        let b = v.new_item_id(&mut rng).unwrap();
        v.put_item(&mut rng, &a, b"from alex").unwrap();
        s.put_item(&mut rng, &b, b"from sam").unwrap();
        v.rename_collection(&alex, "Home").unwrap();
        v.merge(&mut rng, &s, &ByLength).unwrap();
        s.merge(&mut rng, &v, &ByLength).unwrap();
        for x in [&v, &s] {
            assert_eq!(x.collection().unwrap().name, "Home");
            assert_eq!(&*x.get_item(&a).unwrap(), b"from alex");
            assert_eq!(&*x.get_item(&b).unwrap(), b"from sam");
        }
        // A personal vault cannot get member slots, nor a collection
        // password slots.
        assert_eq!(
            v.add_password_slot(&mut rng, Factor::PasswordOnly, COST, PW, None, "")
                .err(),
            Some(Error::FactorMismatch)
        );
    }
}
