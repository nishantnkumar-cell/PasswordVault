//! Tests for travel collections, including the negative cases of
//! travel-mode.md section 10 that the core can check.

use super::*;
use crate::tests::TestRng;
use crate::{Factor as F, KdfCost, Unlock};

/// Item contents and passwords are made at run time, never written as
/// literals in the source.
fn secret_text(tag: &str, rng: &mut TestRng) -> Vec<u8> {
    let n: [u8; 8] = rng::array(rng).unwrap();
    format!("{tag}-{}-{}", std::process::id(), hex8(&n)).into_bytes()
}

fn hex8(b: &[u8; 8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

struct Setup {
    owner: Identity,
    keys: Vec<DeviceKey>,
    recovery: TravelRecovery,
}

impl Setup {
    fn new(rng: &mut TestRng, n: usize) -> Setup {
        Setup {
            owner: Identity::generate(rng).unwrap(),
            keys: (0..n).map(|_| DeviceKey::generate(rng).unwrap()).collect(),
            recovery: TravelRecovery::generate(rng).unwrap(),
        }
    }

    fn device(&self, i: usize) -> TravelDevice {
        TravelDevice {
            device_id: 100 + i as u64,
            public: self.keys[i].public(),
        }
    }

    fn devices(&self) -> Vec<TravelDevice> {
        (0..self.keys.len()).map(|i| self.device(i)).collect()
    }

    fn collection(&self, rng: &mut TestRng) -> (Vault, ItemIdAndData) {
        let mut v = Vault::new_travel_collection(
            rng,
            &self.owner,
            "Banking",
            &self.devices(),
            &self.recovery.public_key(),
        )
        .unwrap();
        let id = v.new_item_id(rng).unwrap();
        let data = secret_text("item", rng);
        v.put_item(rng, &id, &data).unwrap();
        (v, (id, data))
    }
}

type ItemIdAndData = (crate::ItemId, Vec<u8>);

fn parsed(bytes: &[u8]) -> ParsedVault {
    ParsedVault::parse(bytes).unwrap()
}

#[test]
fn every_device_and_the_recovery_code_open_it() {
    let mut rng = TestRng(1);
    let s = Setup::new(&mut rng, 3);
    let (mut v, (id, data)) = s.collection(&mut rng);
    let bytes = v.to_bytes(&mut rng).unwrap();
    let p = parsed(&bytes);
    for k in &s.keys {
        let o = p.unlock_travel_device(k).unwrap();
        assert_eq!(&*o.get_item(&id).unwrap(), &data[..]);
        let c = o.travel_collection(&s.owner.public()).unwrap();
        assert_eq!(c.name, "Banking");
        assert_eq!(c.epoch, 1);
        assert_eq!(c.devices, s.devices());
        assert_eq!(c.recovery_fp, recovery_fp(&s.recovery.public_key()));
    }
    // One slot per device plus one recovery slot, all recipient slots.
    assert_eq!(p.slots().count(), 4);

    // The code as shown, without its prefix, and in lower case.
    let code = s.recovery.code();
    assert!(code.as_str().starts_with(RECOVERY_PREFIX));
    let bare = code.as_str().strip_prefix(RECOVERY_PREFIX).unwrap();
    for typed in [
        code.as_str().to_owned(),
        bare.to_owned(),
        code.as_str().to_lowercase(),
    ] {
        let r = TravelRecovery::from_code(&typed).unwrap();
        let o = p.unlock_travel_recovery(&r).unwrap();
        assert_eq!(&*o.get_item(&id).unwrap(), &data[..]);
    }
}

#[test]
fn wrong_recovery_codes_are_refused() {
    let mut rng = TestRng(2);
    let s = Setup::new(&mut rng, 1);
    let (mut v, _) = s.collection(&mut rng);
    let p = parsed(&v.to_bytes(&mut rng).unwrap());
    let other = TravelRecovery::generate(&mut rng).unwrap();
    assert_eq!(
        p.unlock_travel_recovery(&other).err(),
        Some(Error::NotFound)
    );
    // A typo is caught by the checksum.
    let mut typo: Vec<char> = s.recovery.code().as_str().chars().collect();
    let last = typo.len() - 1;
    typo[last] = if typo[last] == '0' { '1' } else { '0' };
    let typo: String = typo.into_iter().collect();
    assert_eq!(
        TravelRecovery::from_code(&typo).err(),
        Some(Error::BadRecoveryCode)
    );
    // A device that was never added has no slot.
    let stranger = DeviceKey::generate(&mut rng).unwrap();
    assert_eq!(
        p.unlock_travel_device(&stranger).err(),
        Some(Error::NotFound)
    );
}

#[test]
fn family_and_travel_readers_refuse_each_other() {
    let mut rng = TestRng(3);
    let s = Setup::new(&mut rng, 2);
    let (mut v, _) = s.collection(&mut rng);
    let bytes = v.to_bytes(&mut rng).unwrap();
    // The sharing identity holds no slot in a travel collection.
    assert_eq!(
        parsed(&bytes).unlock_member(&s.owner).err(),
        Some(Error::NotFound)
    );
    let opened = parsed(&bytes).unlock_travel_device(&s.keys[0]).unwrap();
    assert!(!opened.is_collection());
    assert!(opened.collection().is_err());

    // A family collection is never a travel collection: not opened by a
    // device key, not read as one, and not hideable.
    let mut fam = Vault::new_collection(&mut rng, &s.owner, "Me", "Family").unwrap();
    let fam_bytes = fam.to_bytes(&mut rng).unwrap();
    assert_eq!(
        parsed(&fam_bytes).unlock_travel_device(&s.keys[0]).err(),
        Some(Error::NotFound)
    );
    assert!(!fam.is_travel_collection());
    assert_eq!(
        fam.travel_collection(&s.owner.public()).err(),
        Some(Error::MembershipNotSigned)
    );
    assert!(
        fam.hide_travel_device(&mut rng, &s.owner, 100, &s.recovery.public_key())
            .is_err()
    );
    assert!(
        fam.add_travel_device(&mut rng, &s.owner, &s.device(0))
            .is_err()
    );
}

#[test]
fn hiding_removes_the_slot_and_rotates_the_key() {
    let mut rng = TestRng(4);
    let s = Setup::new(&mut rng, 3);
    let (mut v, (id, data)) = s.collection(&mut rng);
    let before = v.to_bytes(&mut rng).unwrap();
    let old_d = parsed(&before).unlock_travel_device(&s.keys[2]).unwrap();

    v.hide_travel_device(&mut rng, &s.owner, 102, &s.recovery.public_key())
        .unwrap();
    let after = v.to_bytes(&mut rng).unwrap();
    let p = parsed(&after);

    // D's old key no longer has a slot, and the old collection key (from a
    // copy D kept) does not open the new file.
    assert_eq!(
        p.unlock_travel_device(&s.keys[2]).err(),
        Some(Error::NotFound)
    );
    assert_eq!(p.open_with(&old_d).err(), Some(Error::DifferentKey));
    // A copy from before still opens with the old key: expected until D
    // deletes it (4.2 step 6).
    assert!(parsed(&before).unlock_travel_device(&s.keys[2]).is_ok());

    // The others and the recovery code open the rotated file.
    for k in &s.keys[..2] {
        let o = p.unlock_travel_device(k).unwrap();
        assert_eq!(&*o.get_item(&id).unwrap(), &data[..]);
        let c = o.travel_collection(&s.owner.public()).unwrap();
        assert_eq!(c.epoch, 2);
        assert_eq!(c.devices, s.devices()[..2].to_vec());
    }
    assert!(p.unlock_travel_recovery(&s.recovery).is_ok());

    // D's rotated device key gets no slot by itself.
    let d_new = DeviceKey::generate(&mut rng).unwrap();
    assert_eq!(p.unlock_travel_device(&d_new).err(), Some(Error::NotFound));

    // Hiding again, or a device never listed, is refused; so is a recovery
    // key that is not the collection's.
    assert_eq!(
        v.hide_travel_device(&mut rng, &s.owner, 102, &s.recovery.public_key())
            .err(),
        Some(Error::NotFound)
    );
    let other = TravelRecovery::generate(&mut rng).unwrap();
    assert_eq!(
        v.hide_travel_device(&mut rng, &s.owner, 100, &other.public_key())
            .err(),
        Some(Error::FactorMismatch)
    );
    // Only the person's identity can re-sign the list.
    let eve = Identity::generate(&mut rng).unwrap();
    assert!(
        v.hide_travel_device(&mut rng, &eve, 100, &s.recovery.public_key())
            .is_err()
    );
}

#[test]
fn hiding_the_last_device_leaves_the_recovery_slot() {
    let mut rng = TestRng(5);
    let s = Setup::new(&mut rng, 1);
    let (mut v, (id, data)) = s.collection(&mut rng);
    v.hide_travel_device(&mut rng, &s.owner, 100, &s.recovery.public_key())
        .unwrap();
    let p = parsed(&v.to_bytes(&mut rng).unwrap());
    assert_eq!(
        p.unlock_travel_device(&s.keys[0]).err(),
        Some(Error::NotFound)
    );
    let o = p.unlock_travel_recovery(&s.recovery).unwrap();
    assert_eq!(&*o.get_item(&id).unwrap(), &data[..]);
    assert!(
        o.travel_collection(&s.owner.public())
            .unwrap()
            .devices
            .is_empty()
    );
}

#[test]
fn restoring_wraps_to_the_new_key_only() {
    let mut rng = TestRng(6);
    let s = Setup::new(&mut rng, 2);
    let (mut v, (id, data)) = s.collection(&mut rng);
    v.hide_travel_device(&mut rng, &s.owner, 101, &s.recovery.public_key())
        .unwrap();
    let d_new = DeviceKey::generate(&mut rng).unwrap();
    let restored = TravelDevice {
        device_id: 101,
        public: d_new.public(),
    };
    v.add_travel_device(&mut rng, &s.owner, &restored).unwrap();
    let p = parsed(&v.to_bytes(&mut rng).unwrap());
    let o = p.unlock_travel_device(&d_new).unwrap();
    assert_eq!(&*o.get_item(&id).unwrap(), &data[..]);
    assert_eq!(o.travel_collection(&s.owner.public()).unwrap().epoch, 3);
    assert_eq!(
        p.unlock_travel_device(&s.keys[1]).err(),
        Some(Error::NotFound)
    );
    // Neither the same id nor the same key twice.
    assert_eq!(
        v.add_travel_device(&mut rng, &s.owner, &restored).err(),
        Some(Error::AlreadyMember)
    );
    let same_key = TravelDevice {
        device_id: 999,
        public: d_new.public(),
    };
    assert_eq!(
        v.add_travel_device(&mut rng, &s.owner, &same_key).err(),
        Some(Error::AlreadyMember)
    );
}

#[test]
fn a_changed_list_or_extra_slot_is_caught() {
    let mut rng = TestRng(7);
    let s = Setup::new(&mut rng, 2);
    let owner = s.owner.public();

    // Signed by someone else.
    let eve = Identity::generate(&mut rng).unwrap();
    let v = Vault::new_travel_collection(
        &mut rng,
        &eve,
        "Banking",
        &s.devices(),
        &s.recovery.public_key(),
    )
    .unwrap();
    assert_eq!(
        v.travel_collection(&owner).err(),
        Some(Error::MembershipNotSigned)
    );

    // A key holder adds a slot for a device of their own without the
    // person's signature.
    let (mut v, _) = s.collection(&mut rng);
    let intruder = DeviceKey::generate(&mut rng).unwrap();
    let ip = intruder.public();
    v.push_recipient_slot(&mut rng, ip.fingerprint(), &ip.kem)
        .unwrap();
    assert_eq!(
        v.travel_collection(&owner).err(),
        Some(Error::MembershipNotSigned)
    );

    // A listed device's stored key swapped for another.
    let (mut v, _) = s.collection(&mut rng);
    v.set_setting(&device_setting(100), Some(&ip.to_bytes()))
        .unwrap();
    assert_eq!(
        v.travel_collection(&owner).err(),
        Some(Error::MembershipNotSigned)
    );

    // An extra device key setting that is not listed.
    let (mut v, _) = s.collection(&mut rng);
    v.set_setting(&device_setting(555), Some(&ip.to_bytes()))
        .unwrap();
    assert_eq!(
        v.travel_collection(&owner).err(),
        Some(Error::MembershipNotSigned)
    );

    // A family member list added next to the travel list.
    let (mut v, _) = s.collection(&mut rng);
    v.set_setting(crate::collection::COLLECTION_SETTING, Some(b"x"))
        .unwrap();
    assert_eq!(
        v.travel_collection(&owner).err(),
        Some(Error::MembershipNotSigned)
    );

    // Bad inputs when making one.
    let pk = s.recovery.public_key();
    let dup = vec![s.device(0), s.device(0)];
    assert_eq!(
        Vault::new_travel_collection(&mut rng, &s.owner, "B", &dup, &pk).err(),
        Some(Error::AlreadyMember)
    );
    assert_eq!(
        Vault::new_travel_collection(&mut rng, &s.owner, "B", &[], &pk).err(),
        Some(Error::TooManySlots)
    );
    assert!(Vault::new_travel_collection(&mut rng, &s.owner, " ", &s.devices(), &pk).is_err());
    assert!(
        Vault::new_travel_collection(&mut rng, &s.owner, "B", &s.devices(), &pk[..100]).is_err()
    );
}

// --- records and the rule ---------------------------------------------------

struct Devices {
    keys: Vec<(u64, DeviceKey)>,
}

impl Devices {
    fn new(rng: &mut TestRng) -> Devices {
        Devices {
            keys: (1..=3)
                .map(|i| (i, DeviceKey::generate(rng).unwrap()))
                .collect(),
        }
    }

    fn key(&self, id: u64) -> &DeviceKey {
        &self.keys.iter().find(|k| k.0 == id).unwrap().1
    }

    fn lookup(&self) -> impl Fn(u64) -> Option<DevicePublic> + '_ {
        move |id| self.keys.iter().find(|k| k.0 == id).map(|k| k.1.public())
    }
}

#[test]
fn approvals_name_one_key() {
    let mut rng = TestRng(8);
    let d = Devices::new(&mut rng);
    let a = TravelApproval {
        version: 1,
        device_id: 2,
        device_fp: d.key(2).public().fingerprint(),
        approved_by: 1,
        at: 1_800_000_000,
    };
    let value = a.sign(d.key(1)).unwrap();
    let name = record_setting(APPROVAL_PREFIX, 2);
    let got = TravelApproval::open(&name, &value, &d.lookup()).unwrap();
    assert_eq!(got, a);
    assert!(got.covers(&d.key(2).public()));
    // An approval for an old key does not cover a new one.
    let rotated = DeviceKey::generate(&mut rng).unwrap();
    assert!(!got.covers(&rotated.public()));
    // Filed under another device's name.
    assert_eq!(
        TravelApproval::open(&record_setting(APPROVAL_PREFIX, 3), &value, &d.lookup()).err(),
        Some(Error::Malformed)
    );
    // Signed by a key other than the approver's.
    let forged = a.sign(d.key(3)).unwrap();
    assert_eq!(
        TravelApproval::open(&name, &forged, &d.lookup()).err(),
        Some(Error::BadSignature)
    );
    // An approver unknown to the registry.
    let none = |_: u64| None;
    assert_eq!(
        TravelApproval::open(&name, &value, &none).err(),
        Some(Error::BadSignature)
    );
    // A record of another kind is not an approval.
    let st = TravelState {
        version: 1,
        device_id: 2,
        epoch: 1,
        hidden: vec![],
        since: 0,
        by: 1,
        device_key_epoch: 1,
    }
    .sign(d.key(1))
    .unwrap();
    assert!(TravelApproval::open(&name, &st, &d.lookup()).is_err());
}

fn state(device_id: u64, epoch: u64, hidden: Vec<[u8; 16]>, by: u64) -> TravelState {
    TravelState {
        version: 1,
        device_id,
        epoch,
        hidden,
        since: 1_800_000_000,
        by,
        device_key_epoch: 1,
    }
}

fn restore(device_id: u64, clears: u64, fp: [u8; 32], by: u64) -> TravelRestoreRecord {
    TravelRestoreRecord {
        version: 1,
        device_id,
        clears_epoch: clears,
        device_fp: fp,
        by,
        at: 1_800_000_100,
    }
}

#[test]
fn records_round_trip_and_a_device_cannot_restore_itself() {
    let mut rng = TestRng(9);
    let d = Devices::new(&mut rng);
    let st = state(3, 1, vec![[7; 16]], 1);
    let v = st.sign(d.key(1)).unwrap();
    assert_eq!(
        TravelState::open(&record_setting(STATE_PREFIX, 3), &v, &d.lookup()).unwrap(),
        st
    );
    let fp = d.key(3).public().fingerprint();
    let r = restore(3, 1, fp, 2);
    let rv = r.sign(d.key(2)).unwrap();
    assert_eq!(
        TravelRestoreRecord::open(&record_setting(RESTORE_PREFIX, 3), &rv, &d.lookup()).unwrap(),
        r
    );
    // D cannot sign its own restore.
    assert_eq!(
        restore(3, 1, fp, 3).sign(d.key(3)).err(),
        Some(Error::NotOwner)
    );
    // A restore claiming to be by B but signed by D does not verify.
    let forged = restore(3, 1, fp, 2).sign(d.key(3)).unwrap();
    assert_eq!(
        TravelRestoreRecord::open(&record_setting(RESTORE_PREFIX, 3), &forged, &d.lookup()).err(),
        Some(Error::BadSignature)
    );
    // Too many hidden ids.
    let many = state(3, 1, (0..17u8).map(|i| [i; 16]).collect(), 3);
    assert_eq!(many.sign(d.key(3)).err(), Some(Error::BadSetting));
}

#[test]
fn only_a_restore_by_another_unhidden_travel_device_ends_travel_mode() {
    let ids = vec![[1; 16], [2; 16]];
    let fp = [9; 32];
    let travel = |b: u64| b == 1 || b == 2;
    let st = state(3, 4, ids.clone(), 3);

    // Nothing written: not in travel mode.
    assert!(!status(3, None, None, Some(&fp), &travel).on);
    // Hidden, no restore.
    let s = status(3, Some(&st), None, Some(&fp), &travel);
    assert!(s.on);
    assert_eq!(s.hidden, ids);
    // A valid restore by B clears it.
    let ok = restore(3, 4, fp, 1);
    let s = status(3, Some(&st), Some(&ok), Some(&fp), &travel);
    assert!(!s.on);
    assert!(s.hidden.is_empty());
    // A restore by D itself, by a device that is not a travel device or is
    // hidden, for an older epoch, or for another key, is ignored.
    for bad in [
        restore(3, 4, fp, 3),
        restore(3, 4, fp, 5),
        restore(3, 3, fp, 1),
        restore(3, 4, [8; 32], 1),
        restore(2, 4, fp, 1),
    ] {
        assert!(
            status(3, Some(&st), Some(&bad), Some(&fp), &travel).on,
            "{bad:?}"
        );
    }
    // D writes a newer state with nothing hidden: still in travel mode.
    let empty = state(3, 5, vec![], 3);
    assert!(status(3, Some(&empty), Some(&ok), Some(&fp), &travel).on);
    assert!(status(3, Some(&empty), None, Some(&fp), &travel).on);
    // A state filed for another device does not count for this one.
    assert!(!status(3, Some(&state(2, 1, ids, 1)), None, Some(&fp), &travel).on);
}

// --- restore message ----------------------------------------------------------

#[test]
fn restore_box_opens_only_with_the_new_key() {
    let mut rng = TestRng(10);
    let d_old = DeviceKey::generate(&mut rng).unwrap();
    let d_new = DeviceKey::generate(&mut rng).unwrap();
    let other = DeviceKey::generate(&mut rng).unwrap();
    let ticket = String::from_utf8(secret_text("ticket", &mut rng)).unwrap();
    let msg = TravelRestore {
        version: 1,
        device_id: 3,
        device_fp: d_new.public().fingerprint(),
        collections: vec![([1; 16], ticket)],
    };
    let aad = b"signal header";
    let boxed = msg.seal(&mut rng, &d_new.public(), aad).unwrap();
    assert_eq!(TravelRestore::open(&d_new, 3, aad, &boxed).unwrap(), msg);
    assert!(TravelRestore::open(&d_old, 3, aad, &boxed).is_err());
    assert!(TravelRestore::open(&other, 3, aad, &boxed).is_err());
    assert!(TravelRestore::open(&d_new, 4, aad, &boxed).is_err());
    assert!(TravelRestore::open(&d_new, 3, b"other header", &boxed).is_err());
    // Sealing to a key the message does not name is refused.
    assert_eq!(
        msg.seal(&mut rng, &d_old.public(), aad).err(),
        Some(Error::FactorMismatch)
    );
}

// --- index and compatibility ----------------------------------------------------

#[test]
fn index_bounds() {
    let mut rng = TestRng(11);
    let r = TravelRecovery::generate(&mut rng).unwrap();
    let mut i = TravelIndex::new(r.public_key()).unwrap();
    let one = |n: u8| TravelRef {
        id: [n; 16],
        server: "https://vault.example".into(),
        mailbox: format!("{:032x}", u128::from(n)),
        ca_cert: None,
    };
    for n in 0..16 {
        i.add(one(n)).unwrap();
    }
    assert_eq!(i.add(one(16)).err(), Some(Error::BadSetting));
    assert_eq!(i.collections.len(), 16);
    let v = i.encode().unwrap();
    assert_eq!(TravelIndex::decode(&v).unwrap(), i);

    let mut j = TravelIndex::new(r.public_key()).unwrap();
    assert_eq!(j.add(one(1)), Ok(()));
    assert_eq!(j.add(one(1)).err(), Some(Error::BadSetting));
    let mut bad = one(2);
    bad.mailbox = "XYZ".into();
    assert_eq!(j.add(bad).err(), Some(Error::BadSetting));
    assert!(TravelIndex::new(vec![0; 10]).is_err());
}

#[test]
fn travel_settings_leave_an_own_vault_as_it_was() {
    let mut rng = TestRng(12);
    let mut v = Vault::new(&mut rng).unwrap();
    let pw = String::from_utf8(secret_text("pw", &mut rng)).unwrap();
    let slot = v
        .add_password_slot(&mut rng, F::PasswordOnly, KdfCost::MINIMUM, &pw, None, "p")
        .unwrap();
    let r = TravelRecovery::generate(&mut rng).unwrap();
    let d = DeviceKey::generate(&mut rng).unwrap();
    v.set_setting(
        INDEX_SETTING,
        Some(&TravelIndex::new(r.public_key()).unwrap().encode().unwrap()),
    )
    .unwrap();
    v.set_setting(
        &record_setting(STATE_PREFIX, 7),
        Some(&state(7, 1, vec![[1; 16]], 7).sign(&d).unwrap()),
    )
    .unwrap();
    let bytes = v.to_bytes(&mut rng).unwrap();
    let o = parsed(&bytes)
        .unlock(
            &slot,
            &Unlock::Password {
                password: &pw,
                hw_key: None,
            },
        )
        .unwrap();
    assert!(!o.is_travel_collection());
    assert!(!o.is_collection());
    assert!(o.setting(INDEX_SETTING).is_some());
}

const PK_SHA256: &str = "0053e2128ede20b7ecc01a100dba057beb4988f3692e31c07586d49a1870a740";
const RECOVERY_FP: &str = "a32ec4b0a079fae00b5342a3c6aeb976ab26db8ac63469c699a77318a0333685";
const CODE_SHA256: &str = "4e3489d628e951fd793efb4a9ad9d4a5166b12421cb211cb38d7c5105f0f1be4";

/// Known answers, so the derivation of 3.4 cannot change unnoticed. The
/// secret comes from the deterministic test generator, not a literal.
#[test]
fn recovery_known_answers() {
    use sha2::{Digest, Sha256};
    let r = TravelRecovery::generate(&mut TestRng(42)).unwrap();
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let pk = r.public_key();
    assert_eq!(pk.len(), 1216);
    let got = (
        hex(&Sha256::digest(&pk)),
        hex(&recovery_fp(&pk)),
        hex(&Sha256::digest(r.code().as_str().as_bytes())),
    );
    assert_eq!(got.0, PK_SHA256);
    assert_eq!(got.1, RECOVERY_FP);
    assert_eq!(got.2, CODE_SHA256);
}
