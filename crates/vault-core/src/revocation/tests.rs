// Tables read best with every record written out in place.
#![allow(clippy::cloned_ref_to_slice_refs)]

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::*;
use crate::tests::TestRng;

fn rev(target: u64, revoker: u64, epoch: u64) -> DeviceRevocation {
    DeviceRevocation {
        target,
        target_fp: [target as u8; 32],
        target_standby_fp: [!(target as u8); 32],
        revoker,
        epoch,
        at: 1_800_000_000u64.wrapping_add(epoch),
        reason: Reason::Lost,
        auth: Auth::Hardware,
    }
}

fn dispute(target: u64, revoker: u64, epoch: u64) -> DeviceRevocation {
    DeviceRevocation {
        reason: Reason::Dispute,
        ..rev(target, revoker, epoch)
    }
}

fn dec(
    target: u64,
    decider: u64,
    epoch: u64,
    verdict: Verdict,
    settles: &[(u64, u64)],
) -> DeviceDecision {
    DeviceDecision {
        target,
        verdict,
        epoch,
        settles: settles.to_vec(),
        decider,
        at: 1_800_000_000 + epoch,
        auth: Auth::Hardware,
    }
}

/// B revokes D without a contest: a revocation and a decision with the same
/// epoch (design 4.2 step 2).
fn revoke(target: u64, by: u64, epoch: u64) -> (DeviceRevocation, DeviceDecision) {
    (
        rev(target, by, epoch),
        dec(target, by, epoch, Verdict::Revoke, &[(by, epoch)]),
    )
}

fn ledger(revs: &[DeviceRevocation], decs: &[DeviceDecision]) -> Ledger {
    Ledger {
        revocations: revs.to_vec(),
        decisions: decs.to_vec(),
        ..Ledger::default()
    }
}

use State::*;

const A: u64 = 1;
const B: u64 = 2;
const C: u64 = 3;
const D: u64 = 4;
const E: u64 = 5;
const LOCKED: u64 = 9;

/// Design 9: the state computation, table-driven.
#[test]
fn states_follow_the_records() {
    let (rd, dd) = revoke(D, B, 1);
    let (ra, da) = revoke(A, C, 1);
    let (rb, db) = revoke(B, D, 1);
    let (rc, dc) = revoke(C, B, 1);
    let (rb2, db2) = revoke(B, A, 1);
    #[allow(clippy::type_complexity)]
    let cases: Vec<(&str, Ledger, Vec<(u64, State)>)> = vec![
        ("nothing", ledger(&[], &[]), vec![(D, Active), (B, Active)]),
        (
            "single uncontested revoke is settled",
            ledger(&[rd.clone()], &[dd.clone()]),
            vec![(D, SettledRevoked), (B, Active), (LOCKED, Active)],
        ),
        (
            "a revocation whose decision has not synced yet",
            ledger(&[rd.clone()], &[]),
            vec![(D, RevokedUnsettled), (B, Active)],
        ),
        (
            "mutual revoke, no decisions",
            ledger(&[rev(D, B, 1), rev(B, D, 2)], &[]),
            vec![(D, Disputed), (B, Disputed), (LOCKED, Active)],
        ),
        (
            "D answers B's settled revoke with a dispute record: ignored (review 5a)",
            ledger(&[rd.clone(), dispute(B, D, 2)], &[dd.clone()]),
            vec![(D, SettledRevoked), (B, Active)],
        ),
        (
            "D answers at B's epoch with a decision revoking B (review 5c)",
            ledger(
                &[rd.clone()],
                &[dd.clone(), dec(B, D, 1, Verdict::Revoke, &[(B, 1)])],
            ),
            vec![(D, Disputed), (B, Disputed)],
        ),
        (
            "two devices revoked each other; one resolves, revoking the other (review 5d)",
            ledger(
                &[rd.clone(), rb.clone()],
                &[
                    dd.clone(),
                    db.clone(),
                    dec(B, D, 2, Verdict::Revoke, &[(B, 1), (D, 1)]),
                ],
            ),
            vec![(B, SettledRevoked), (D, Active)],
        ),
        (
            "a decision about its own decider is ignored (review 5a)",
            ledger(
                &[rd.clone()],
                &[dd.clone(), dec(D, D, 2, Verdict::Keep, &[(B, 1)])],
            ),
            vec![(D, SettledRevoked)],
        ),
        (
            "a dispute record alone",
            ledger(&[dispute(D, B, 1)], &[]),
            vec![(D, Disputed), (B, Disputed), (A, Active)],
        ),
        (
            "concurrent revokes before sync",
            ledger(&[rd.clone(), rb.clone()], &[dd.clone(), db.clone()]),
            vec![(D, Disputed), (B, Disputed)],
        ),
        (
            "three-device cycle, each settled on its own",
            ledger(
                &[rc.clone(), ra.clone(), rb2.clone()],
                &[dc.clone(), da.clone(), db2.clone()],
            ),
            vec![(A, Disputed), (B, Disputed), (C, Disputed), (D, Active)],
        ),
        (
            "three-device cycle, no decisions",
            ledger(&[rev(B, A, 1), rev(C, B, 2), rev(A, C, 3)], &[]),
            vec![(A, Disputed), (B, Disputed), (C, Disputed)],
        ),
        (
            "a keep decision",
            ledger(&[rev(D, C, 1)], &[dec(D, B, 2, Verdict::Keep, &[(C, 1)])]),
            vec![(D, Kept), (C, Active)],
        ),
        (
            "a keep decision superseded by a newer revocation",
            ledger(
                &[rev(D, C, 1), rev(D, E, 3)],
                &[dec(D, B, 2, Verdict::Keep, &[(C, 1)])],
            ),
            vec![(D, RevokedUnsettled)],
        ),
        (
            "... which is then settled",
            ledger(
                &[rev(D, C, 1), rev(D, E, 3)],
                &[
                    dec(D, B, 2, Verdict::Keep, &[(C, 1)]),
                    dec(D, E, 3, Verdict::Revoke, &[(E, 3)]),
                ],
            ),
            vec![(D, SettledRevoked)],
        ),
        (
            "disagreeing decisions at the same epoch",
            ledger(
                &[rev(D, C, 1)],
                &[
                    dec(D, B, 2, Verdict::Keep, &[(C, 1)]),
                    dec(D, A, 2, Verdict::Revoke, &[(C, 1)]),
                ],
            ),
            vec![(D, Disputed)],
        ),
        (
            "a dispute resolved: keep B, revoke D",
            ledger(
                &[rd.clone(), dispute(B, D, 2)],
                &[
                    dd.clone(),
                    dec(B, A, 3, Verdict::Keep, &[(D, 2)]),
                    dec(D, A, 3, Verdict::Revoke, &[(B, 1)]),
                ],
            ),
            vec![(D, SettledRevoked), (B, Kept)],
        ),
        (
            "a later revoke by the same revoker of another device",
            ledger(
                &[rd.clone(), rev(C, B, 2)],
                &[dd.clone(), dec(C, B, 2, Verdict::Revoke, &[(B, 2)])],
            ),
            vec![(D, SettledRevoked), (C, SettledRevoked), (B, Active)],
        ),
    ];
    for (name, l, want) in cases {
        for (dev, s) in want {
            assert_eq!(l.state(dev), s, "{name}: device {dev}");
        }
    }
}

/// Design 4.2 step 2, and review blocker 5b: only live revocations that
/// name the device contest its revoke.
#[test]
fn the_contest_check() {
    let (rd, dd) = revoke(D, B, 1);
    let a = ledger(&[rd.clone()], &[dd.clone()]).analyze();
    // B may go on. D is settled revoked: its answer would be ignored, and
    // nothing live names D's target... but B's revocation of D is settled,
    // not live, so D is not contesting either; vaultd refuses a revoked
    // device on its own.
    assert!(!a.contests(B, D));
    assert!(!a.contests(A, D));
    // A live revocation of B (by D, before B's was settled) stops B.
    let a = ledger(&[rev(B, D, 1)], &[]).analyze();
    assert!(a.contests(B, D));
    // A live revocation of B by someone else stops B too.
    let a = ledger(&[rd.clone(), rev(B, C, 2)], &[dd.clone()]).analyze();
    assert!(a.contests(B, D));
    // ... but not once a decision kept B, nor an old superseded one by D.
    let l = ledger(
        &[rd, rev(B, C, 2), rev(B, D, 1)],
        &[dd, dec(B, A, 3, Verdict::Keep, &[(C, 2), (D, 1)])],
    );
    assert!(!l.analyze().contests(B, D));
    assert_eq!(l.state(B), Kept);
}

#[test]
fn epochs_count_up_and_never_wrap() {
    assert_eq!(ledger(&[], &[]).analyze().next_epoch(&[]), Some(1));
    let (r, d) = revoke(D, B, 7);
    assert_eq!(ledger(&[r], &[d]).analyze().next_epoch(&[]), Some(8));
    assert_eq!(
        ledger(&[rev(D, B, MAX_EPOCH)], &[])
            .analyze()
            .next_epoch(&[]),
        None
    );
}

/// Review blocker 1: D signs a record at the highest epoch before it is
/// revoked. A record above the bound is refused when read; one at the bound
/// does not stop B revoking D (D's own records are left out of the epoch
/// of a revoke of D), and once D is revoked it is ignored.
#[test]
fn a_record_at_the_highest_epoch_does_not_block_a_revoke() {
    let mut rng = TestRng(12);
    let d = DeviceKey::generate(&mut rng).unwrap();
    let over = rev(B, D, MAX_EPOCH + 1);
    assert!(over.sign(&d).is_err());
    let mut forged = format::encode(&RevocationV1 {
        version: 1,
        target: B,
        target_fp: [0; 32],
        target_standby_fp: [0; 32],
        revoker: D,
        epoch: u64::MAX,
        at: 0,
        reason: 1,
        auth: 1,
    });
    let sig = d.sign_for(SignContext::DeviceRevoke, &forged).unwrap();
    forged = format::encode(&Signed {
        record: forged,
        sig,
    });
    assert_eq!(
        DeviceRevocation::open(&revocation_name(B, D), &forged, &d.public()).err(),
        Some(Error::Malformed)
    );

    let blocker = rev(B, D, MAX_EPOCH);
    let l = ledger(&[blocker.clone()], &[]);
    let a = l.analyze();
    assert_eq!(a.next_epoch(&[]), None);
    let e = a.next_epoch(&[D]).unwrap();
    assert_eq!(e, 1);
    // B's revoke of D at that epoch is uncontested only because vaultd
    // resolves the contest first; here, settled, it holds and D's record
    // is ignored.
    let (r, dd) = revoke(D, B, e);
    let l = ledger(&[blocker, r], &[dd]);
    let a = l.analyze();
    assert_eq!(a.state(D), SettledRevoked);
    assert_eq!(a.state(B), Active);
    assert_eq!(a.ignored(), [(Kind::Revocation, B, D)]);
}

/// Review blocker 8: thousands of hostile records are taken in at once,
/// quickly, and a tainted device is never active.
#[test]
fn thousands_of_records_are_cheap_and_taint_is_never_active() {
    let mut revs = Vec::new();
    let mut decs = Vec::new();
    for i in 0..4000u64 {
        revs.push(rev(1000 + i % 50, 2000 + i, 1 + i % 300));
        decs.push(dec(
            1000 + i % 50,
            3000 + i,
            1 + i % 300,
            Verdict::Keep,
            &[],
        ));
    }
    let (r, d) = revoke(D, B, 400);
    revs.push(r);
    decs.push(d);
    let mut l = ledger(&revs, &decs);
    l.flooded.insert(E, [A, D].into());
    let start = std::time::Instant::now();
    let a = l.analyze();
    let mut n = 0;
    for t in 0..6000u64 {
        n += usize::from(a.state(t) == Disputed);
    }
    assert!(n > 0);
    assert!(
        start.elapsed() < std::time::Duration::from_secs(10),
        "{:?}",
        start.elapsed()
    );
    assert_eq!(a.state(A), Disputed);
    assert_eq!(a.state(E), Disputed);
    // Settled revoked stays revoked even when tainted.
    assert_eq!(a.state(D), SettledRevoked);
    // A decision keeping a device the flood names settles it.
    let mut kept = l.clone();
    kept.decisions.push(dec(A, B, 450, Verdict::Keep, &[]));
    assert_eq!(kept.state(A), Kept);
    // Once the flooding signer is revoked, what it names is read as usual.
    let (r, d) = revoke(E, B, 500);
    l.revocations.push(r);
    l.decisions.push(d);
    let a = l.analyze();
    assert_eq!(a.state(A), Active);
    assert_eq!(a.state(E), SettledRevoked);
}

/// Design 9: pruning keeps only the newest records of a target, and never
/// one that decides a state.
#[test]
fn pruning_keeps_the_deciding_records() {
    let revs: Vec<_> = (1..=6).map(|i| rev(D, 10 + i, i)).collect();
    let mut decs = vec![dec(D, B, 7, Verdict::Revoke, &[(16, 6)])];
    // An old decision too.
    decs.push(dec(D, A, 1, Verdict::Keep, &[]));
    let l = ledger(&revs, &decs);
    assert_eq!(l.state(D), SettledRevoked);
    let gone = l.prunable();
    assert!(!gone.is_empty());
    assert!(!gone.contains(&decision_name(D, B)));
    let mut after = l.clone();
    after
        .revocations
        .retain(|r| !gone.contains(&r.setting_name()));
    after
        .decisions
        .retain(|d| !gone.contains(&d.setting_name()));
    assert!(after.revocations.len() + after.decisions.len() >= KEEP_PER_TARGET);
    for dev in [A, B, D, 11, 12, 13, 14, 15, 16] {
        assert_eq!(after.state(dev), l.state(dev), "device {dev}");
    }

    // In a dispute nothing that keeps it a dispute is pruned.
    let mut revs: Vec<_> = (1..=6).map(|i| rev(D, 10 + i, i)).collect();
    revs.push(dispute(B, D, 7));
    let l = ledger(&revs, &[]);
    let gone = l.prunable();
    assert!(!gone.contains(&revocation_name(B, D)));

    // Thousands of records prune quickly.
    let revs: Vec<_> = (0..3000u64)
        .map(|i| rev(100 + i % 500, 5000 + i, 1 + i))
        .collect();
    let start = std::time::Instant::now();
    let _ = ledger(&revs, &[]).prunable();
    assert!(start.elapsed() < std::time::Duration::from_secs(10));
}

#[test]
fn records_round_trip_and_verify() {
    let mut rng = TestRng(11);
    let b = DeviceKey::generate(&mut rng).unwrap();
    let other = DeviceKey::generate(&mut rng).unwrap();
    let r = rev(D, B, 3);
    let v = r.sign(&b).unwrap();
    assert!(v.len() < 8 * 1024);
    assert_eq!(
        DeviceRevocation::open(&revocation_name(D, B), &v, &b.public()).unwrap(),
        r
    );
    // Another key, another name, a flipped byte: refused.
    assert_eq!(
        DeviceRevocation::open(&revocation_name(D, B), &v, &other.public()).err(),
        Some(Error::BadSignature)
    );
    assert_eq!(
        DeviceRevocation::open(&revocation_name(D, C), &v, &b.public()).err(),
        Some(Error::Malformed)
    );
    let mut bad = v.clone();
    let at = bad.len() / 4;
    bad[at] ^= 1;
    assert!(DeviceRevocation::open(&revocation_name(D, B), &bad, &b.public()).is_err());
    // A revocation of oneself is malformed.
    assert!(rev(B, B, 1).sign(&b).is_err());
    // A decision is signed under its own context: a revocation's signature
    // does not make it a decision.
    let d = dec(D, B, 3, Verdict::Revoke, &[(B, 3)]);
    let dv = d.sign(&b).unwrap();
    assert_eq!(
        DeviceDecision::open(&decision_name(D, B), &dv, &b.public()).unwrap(),
        d
    );
    assert!(DeviceDecision::open(&decision_name(D, B), &v, &b.public()).is_err());
    assert!(DeviceRevocation::open(&revocation_name(D, B), &dv, &b.public()).is_err());
    // Too many settled pairs.
    let big = dec(D, B, 3, Verdict::Keep, &vec![(1, 1); MAX_SETTLES + 1]);
    assert!(big.sign(&b).is_err());
}

#[test]
fn names_parse_one_way_only() {
    assert_eq!(
        parse_name("device-revoked/0000000000000004/0000000000000002"),
        Some((Kind::Revocation, 4, 2))
    );
    assert_eq!(
        parse_name("device-decision/00000000000000ff/0000000000000002"),
        Some((Kind::Decision, 255, 2))
    );
    for bad in [
        "device-revoked/00000000000000FF/0000000000000002",
        "device-revoked/0000000000000004",
        "device-revoked/0000000000000004/000000000000002",
        "device-revoked/0000000000000004/0000000000000002/",
        "device/0000000000000004",
        "device-decision/+000000000000004/0000000000000002",
    ] {
        assert_eq!(parse_name(bad), None, "{bad}");
    }
}

/// Pinned (deterministic ML-DSA and Ed25519): a change here changes every
/// revocation and decision on disk.
#[test]
fn known_answers() {
    let key = DeviceKey::from_seed(Zeroizing::new([1; 32]));
    let r = rev(D, B, 3).sign(&key).unwrap();
    let d = dec(D, B, 3, Verdict::Revoke, &[(B, 3)]).sign(&key).unwrap();
    let hex = |b: &[u8]| data_encoding::HEXLOWER.encode(b);
    assert_eq!(hex(&Sha256::digest(&r)), REVOCATION_SHA256);
    assert_eq!(hex(&Sha256::digest(&d)), DECISION_SHA256);
}

const REVOCATION_SHA256: &str = "b95172df1d427180783ab8a464f61de2353a08cb8c45e1405b1bc7b43147f207";
const DECISION_SHA256: &str = "102ccb3eb9a5e85ebc54f6cc17307c618658a1fdfd668522a049a1c446bc4a4b";
