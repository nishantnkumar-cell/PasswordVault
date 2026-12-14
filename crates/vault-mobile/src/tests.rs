use super::*;

const PW: &str = "correct horse battery";

fn new_vault() -> NewVault {
    create_with_cost(PW.into(), 1, KdfCost::MINIMUM).unwrap()
}

fn login(title: &str, url: &str) -> ItemEdit {
    ItemEdit {
        kind: Kind::Login,
        title: title.into(),
        username: "alex@example.com".into(),
        password: ["pa", "ss", "word"].concat(),
        urls: vec![UrlRecord {
            url: url.into(),
            match_subdomains: false,
            allow_http: false,
        }],
        totp: TotpEdit::Set {
            input: "JBSWY3DPEHPK3PXP".into(),
        },
        card: None,
        identity: None,
        fields: vec![],
        notes: String::new(),
    }
}

#[test]
fn create_save_reopen_with_password_and_recovery() {
    let nv = new_vault();
    let s = &nv.session;
    let id = s.save_item(None, login("GitHub", "github.com")).unwrap();
    let bytes = s.to_bytes().unwrap();

    let locked = LockedVault::new(bytes).unwrap();
    assert!(locked.has_password_slot());
    assert_eq!(locked.vault_id(), s.vault_id());
    assert!(matches!(
        locked.unlock_password("wrong password".into(), 2),
        Err(MobileError::WrongCredential)
    ));
    let a = locked.unlock_password(PW.into(), 2).unwrap();
    let item = a.item(id.clone()).unwrap();
    assert_eq!(item.title, "GitHub");
    assert_eq!(item.urls[0].url, "https://github.com");
    assert!(item.has_totp);
    let b = locked.unlock_recovery(nv.recovery_code.clone(), 2).unwrap();
    assert_eq!(b.items().len(), 1);
    let slots = b.slots();
    assert!(
        slots
            .iter()
            .any(|s| s.factor == "password" && s.label == "password")
    );
    assert!(slots.iter().any(|s| s.factor == "recovery code"));
}

#[test]
fn biometric_park_and_resume() {
    let nv = new_vault();
    let wrap = vec![7u8; 32];
    let parked = nv.session.park(wrap.clone()).unwrap();
    let locked = LockedVault::new(nv.session.to_bytes().unwrap()).unwrap();
    assert!(locked.resume(parked.clone(), wrap, 1).is_ok());
    assert!(matches!(
        locked.resume(parked.clone(), vec![8u8; 32], 1),
        Err(MobileError::WrongCredential)
    ));
    assert!(locked.resume(parked, vec![7u8; 31], 1).is_err());
}

#[test]
fn edit_keeps_seed_and_created_time() {
    let s = new_vault().session;
    let id = s
        .save_item(None, login("GitHub", "https://github.com"))
        .unwrap();
    let before = s.item(id.clone()).unwrap();
    let mut e = login("GitHub (personal)", "https://github.com");
    e.totp = TotpEdit::Keep;
    s.save_item(Some(id.clone()), e).unwrap();
    let after = s.item(id.clone()).unwrap();
    assert_eq!(after.title, "GitHub (personal)");
    assert!(after.has_totp);
    assert_eq!(after.created, before.created);
    let code = s.totp(id.clone(), 59).unwrap().unwrap();
    assert_eq!(code.code.len(), 6);
    assert_eq!(code.remaining, 1);

    let mut e = login("GitHub", "https://github.com");
    e.totp = TotpEdit::Remove;
    s.save_item(Some(id.clone()), e).unwrap();
    assert!(s.totp(id.clone(), 0).unwrap().is_none());
    s.delete_item(id.clone()).unwrap();
    assert!(matches!(s.item(id), Err(MobileError::NotFound)));
}

#[test]
fn bad_input_is_refused() {
    let s = new_vault().session;
    let mut e = login("  ", "https://github.com");
    assert!(matches!(
        s.save_item(None, e.clone()),
        Err(MobileError::Invalid { .. })
    ));
    e.title = "x".into();
    e.totp = TotpEdit::Set {
        input: "not base32!".into(),
    };
    assert!(matches!(
        s.save_item(None, e),
        Err(MobileError::Invalid { .. })
    ));
    assert!(matches!(s.item("zz".into()), Err(MobileError::NotFound)));
    assert!(create_with_cost("short".into(), 1, KdfCost::MINIMUM).is_err());
}

#[test]
fn autofill_matches_origin_only() {
    let s = new_vault().session;
    s.save_item(None, login("GitHub", "https://github.com"))
        .unwrap();
    let mut wide = login("Example", "https://www.example.com");
    wide.urls[0].match_subdomains = true;
    s.save_item(None, wide).unwrap();
    assert_eq!(s.logins_for("github.com".into()).len(), 1);
    assert_eq!(s.logins_for("https://github.com/login".into()).len(), 1);
    assert!(s.logins_for("github.com.evil.example".into()).is_empty());
    assert!(s.logins_for("http://github.com".into()).is_empty());
    assert_eq!(
        s.logins_for("accounts.example.com".into())[0].title,
        "Example"
    );
}

#[test]
fn cards_and_identities_round_trip() {
    let s = new_vault().session;
    let mut e = login("Visa", "");
    e.kind = Kind::Card;
    e.card = Some(CardRecord {
        holder: "Alex Example".into(),
        number: "4242 4242 4242 4242".into(),
        exp_month: 8,
        exp_year: 2029,
        ..Default::default()
    });
    let id = s.save_item(None, e).unwrap();
    let d = s.item(id).unwrap();
    let c = d.card.unwrap();
    assert_eq!(c.number, "4242424242424242");
    assert_eq!(c.brand.as_deref(), Some("Visa"));
    assert!(c.number_valid);
    // Login parts are cleared for a card.
    assert!(d.username.is_empty() && !d.has_totp && d.urls.is_empty());
    let list = s.items();
    assert_eq!(list[0].kind, Kind::Card);
    assert!(list[0].subtitle.contains("4242"));
}

#[test]
fn sync_merge_between_two_phones() {
    let a = new_vault().session;
    let bytes = a.to_bytes().unwrap();
    let b = LockedVault::new(bytes)
        .unwrap()
        .unlock_password(PW.into(), 2)
        .unwrap();
    a.save_item(None, login("GitHub", "https://github.com"))
        .unwrap();
    b.save_item(None, login("GitLab", "https://gitlab.com"))
        .unwrap();
    let r = a.merge(b.to_bytes().unwrap(), None).unwrap();
    assert!(r.changed && r.other_behind);
    let r = b.merge(a.to_bytes().unwrap(), None).unwrap();
    assert!(r.changed && !r.other_behind);
    assert_eq!(a.items().len(), 2);
    assert_eq!(b.items().len(), 2);
    let other = new_vault().session;
    assert!(matches!(
        a.merge(other.to_bytes().unwrap(), None),
        Err(MobileError::DifferentVault)
    ));
}

#[test]
fn helpers() {
    let p = generate_password(GeneratorOptions {
        length: 24,
        lower: true,
        upper: true,
        digits: true,
        symbols: false,
        avoid_ambiguous: true,
    })
    .unwrap();
    assert_eq!(p.chars().count(), 24);
    assert!(
        generate_password(GeneratorOptions {
            length: 24,
            lower: false,
            upper: false,
            digits: false,
            symbols: false,
            avoid_ambiguous: false,
        })
        .is_err()
    );
    assert_eq!(
        host_of("GitHub.com/login".into()).as_deref(),
        Some("github.com")
    );
    assert!(host_of("ftp://x".into()).is_none());
    assert_eq!(
        preview_totp("JBSWY3DPEHPK3PXP".into(), 0).unwrap().period,
        30
    );
}

#[test]
fn add_code_to_a_new_or_existing_login() {
    let v = new_vault();
    let s = v.session;
    let link = "otpauth://totp/Example:alex%40example.com?secret=JBSWY3DPEHPK3PXP&issuer=Example";
    assert_eq!(
        code_label(link.into()),
        Some(CodeLabel {
            issuer: "Example".into(),
            account: "alex@example.com".into()
        })
    );
    assert!(code_label("JBSWY3DPEHPK3PXP".into()).is_none());

    // A new login takes its name from the link.
    let id = s
        .add_code(link.into(), String::new(), String::new(), None)
        .unwrap();
    let d = s.item(id.clone()).unwrap();
    assert_eq!(
        (d.title.as_str(), d.username.as_str()),
        ("Example", "alex@example.com")
    );
    assert!(d.has_totp && d.password.is_empty());
    // A bare key needs a name.
    assert!(
        s.add_code("JBSWY3DPEHPK3PXP".into(), " ".into(), String::new(), None)
            .is_err()
    );

    // An existing login keeps everything else.
    let mut edit = login("Mail", "https://mail.example.com");
    edit.totp = TotpEdit::Keep;
    let mail = s.save_item(None, edit).unwrap();
    assert!(!s.item(mail.clone()).unwrap().has_totp);
    let same = s
        .add_code(
            "JBSWY3DPEHPK3PXP".into(),
            String::new(),
            String::new(),
            Some(mail.clone()),
        )
        .unwrap();
    assert_eq!(same, mail);
    let d = s.item(mail).unwrap();
    assert!(d.has_totp);
    assert_eq!(d.password, ["pa", "ss", "word"].concat());
    assert!(
        s.add_code("not a key!".into(), "X".into(), String::new(), None)
            .is_err()
    );

    // A secure note can't keep a code, so it is refused, not dropped.
    let mut note = login("Router", "");
    note.kind = Kind::Note;
    note.totp = TotpEdit::Keep;
    let note = s.save_item(None, note).unwrap();
    assert!(
        s.add_code(
            "JBSWY3DPEHPK3PXP".into(),
            String::new(),
            String::new(),
            Some(note)
        )
        .is_err()
    );
}

#[test]
fn styled_passwords() {
    let words = generate_styled(PasswordStyle::Words {
        words: 4,
        separator: "-".into(),
        capitalize: false,
        number_and_symbol: false,
    })
    .unwrap();
    assert_eq!(words.split('-').count(), 4);
    let apple = generate_styled(PasswordStyle::Apple).unwrap();
    assert_eq!(apple.len(), 20);
    assert!(password_strength(PasswordStyle::Apple) > 70.0);
    assert_eq!(
        password_strength(PasswordStyle::Words {
            words: 1,
            separator: String::new(),
            capitalize: true,
            number_and_symbol: false
        }) as u32,
        12
    );
}

#[test]
fn change_password_keeps_items_and_recovery() {
    let nv = new_vault();
    let s = &nv.session;
    s.save_item(None, login("GitHub", "github.com")).unwrap();
    assert!(matches!(
        s.change_password("wrong password".into(), "a new master password".into()),
        Err(MobileError::WrongCredential)
    ));
    assert!(matches!(
        s.change_password(PW.into(), "short".into()),
        Err(MobileError::Invalid { .. })
    ));
    s.change_password(PW.into(), "a new master password".into())
        .unwrap();
    assert_eq!(
        s.slots().iter().filter(|x| x.factor == "password").count(),
        1
    );

    let locked = LockedVault::new(s.to_bytes().unwrap()).unwrap();
    assert!(matches!(
        locked.unlock_password(PW.into(), 2),
        Err(MobileError::WrongCredential)
    ));
    let a = locked
        .unlock_password("a new master password".into(), 2)
        .unwrap();
    assert_eq!(a.items().len(), 1);
    locked.unlock_recovery(nv.recovery_code.clone(), 2).unwrap();
}

#[test]
fn new_recovery_code_replaces_the_old_one() {
    let nv = new_vault();
    let s = &nv.session;
    let code = s.new_recovery_code().unwrap();
    assert_ne!(code, nv.recovery_code);
    assert_eq!(
        s.slots()
            .iter()
            .filter(|x| x.factor == "recovery code")
            .count(),
        1
    );
    let locked = LockedVault::new(s.to_bytes().unwrap()).unwrap();
    assert!(locked.unlock_recovery(nv.recovery_code.clone(), 2).is_err());
    locked.unlock_recovery(code, 2).unwrap();
}

#[test]
fn remove_slot_keeps_the_last_password() {
    let nv = new_vault();
    let s = &nv.session;
    let slots = s.slots();
    let pw = slots.iter().find(|x| x.factor == "password").unwrap();
    let rc = slots.iter().find(|x| x.factor == "recovery code").unwrap();
    assert!(matches!(
        s.remove_slot(pw.id.clone()),
        Err(MobileError::Invalid { .. })
    ));
    s.remove_slot(rc.id.clone()).unwrap();
    assert_eq!(s.slots().len(), 1);
    assert!(s.remove_slot(rc.id.clone()).is_err());
}

#[test]
fn revoke_others_rekeys_and_makes_a_new_code() {
    let nv = new_vault();
    let s = &nv.session;
    let id = s.save_item(None, login("GitHub", "github.com")).unwrap();
    // Another phone with the old key, holding a stale copy.
    let old = LockedVault::new(s.to_bytes().unwrap())
        .unwrap()
        .unlock_password(PW.into(), 2)
        .unwrap();
    assert!(matches!(
        s.revoke_others("wrong password".into()),
        Err(MobileError::WrongCredential)
    ));
    let code = s.revoke_others(PW.into()).unwrap();
    let factors: Vec<String> = s.slots().into_iter().map(|x| x.factor).collect();
    assert_eq!(factors, ["password", "recovery code"]);

    let bytes = s.to_bytes().unwrap();
    let locked = LockedVault::new(bytes.clone()).unwrap();
    assert!(locked.unlock_recovery(nv.recovery_code.clone(), 3).is_err());
    let b = locked.unlock_recovery(code, 3).unwrap();
    assert_eq!(b.item(id).unwrap().title, "GitHub");
    // The other device needs the password once to take the new key.
    assert!(matches!(
        old.merge(bytes.clone(), None),
        Err(MobileError::Rekeyed)
    ));
    assert!(old.merge(bytes, Some(PW.into())).unwrap().rekeyed);
}

#[test]
fn import_bitwarden_and_csv() {
    let nv = new_vault();
    let s = &nv.session;
    let json = r#"{"encrypted":false,"items":[
        {"type":1,"name":"Example","login":{"username":"alex@example.com","password":"pw",
         "uris":[{"uri":"https://example.com/login"}]}},
        {"type":2,"name":"Wifi","notes":"pass: abc"},
        {"type":5,"name":"SSH key"}]}"#;
    let r = s.import_export(format!("\u{feff}  {json}")).unwrap();
    assert_eq!(
        (r.imported, r.skipped, r.format.as_str()),
        (2, 1, "Bitwarden")
    );

    // Apple Passwords' export.
    let csv = "Title,URL,Username,Password,Notes,OTPAuth\n\
               Shop,https://shop.example.com/,alex@example.com,pw2,,otpauth://totp/Shop?secret=JBSWY3DPEHPK3PXP\n";
    let r = s.import_export(csv.into()).unwrap();
    assert_eq!((r.imported, r.format.as_str()), (1, "CSV"));
    let shop = s.items().into_iter().find(|i| i.title == "Shop").unwrap();
    assert!(shop.has_totp);
    assert_eq!(s.items().len(), 3);

    assert!(matches!(
        s.import_export("not,an,export\n1,2,3\n".into()),
        Err(MobileError::Invalid { .. })
    ));
    assert!(matches!(
        s.import_export(r#"{"encrypted":true,"items":[]}"#.into()),
        Err(MobileError::Invalid { .. })
    ));
}

#[test]
fn ssh_keys_generate_and_show_public_half() {
    let nv = new_vault();
    let s = &nv.session;
    assert!(
        s.generate_ssh_key("  ".into(), SshKeyKind::Ed25519, false)
            .is_err()
    );
    let id = s
        .generate_ssh_key("Laptop".into(), SshKeyKind::Ed25519, true)
        .unwrap();
    let k = s.key_public(id.clone()).unwrap().unwrap();
    assert_eq!(
        (k.kind.as_str(), k.algorithm.as_str()),
        ("SSH", "ssh-ed25519")
    );
    assert!(k.public_text.starts_with("ssh-ed25519 AAAA") && k.public_text.ends_with(" Laptop"));
    assert!(k.fingerprint.starts_with("SHA256:"));
    assert!(k.confirm);
    let summary = s.items().into_iter().find(|i| i.id == id).unwrap();
    assert!(summary.has_key);
    assert!(s.item(id.clone()).unwrap().not_quantum_safe.is_some());

    let id = s
        .generate_ssh_key("Old server".into(), SshKeyKind::EcdsaP256, false)
        .unwrap();
    let k = s.key_public(id).unwrap().unwrap();
    assert_eq!(k.algorithm, "ecdsa-sha2-nistp256");

    let plain = s.save_item(None, login("GitHub", "github.com")).unwrap();
    assert!(s.item(plain.clone()).unwrap().not_quantum_safe.is_none());
    assert!(s.key_public(plain).unwrap().is_none());
}

/// The label follows the primary key's algorithm: a post-quantum key has
/// none, a classic one has it.
#[test]
fn only_classic_openpgp_keys_are_labelled() {
    use pgp::composed::{KeyType, SecretKeyParamsBuilder};
    use pgp::ser::Serialize;
    use pgp::types::KeyVersion;
    use vault_core::item::{ItemData, KeyData};

    let nv = new_vault();
    let s = &nv.session;
    for (post_quantum, key_type, version) in [
        (true, KeyType::MlDsa65Ed25519, KeyVersion::V6),
        (false, KeyType::Ed25519Legacy, KeyVersion::V4),
    ] {
        let mut params = SecretKeyParamsBuilder::default();
        params
            .version(version)
            .key_type(key_type)
            .can_certify(true)
            .can_sign(true)
            .primary_user_id("Alex Example <alex@example.com>".into());
        let k = params.build().unwrap().generate(rand::rngs::OsRng).unwrap();
        let tsk = k.to_bytes().unwrap();
        assert_eq!(manage::pgp_is_post_quantum(&tsk), Some(post_quantum));
        let mut item = ItemData::default();
        item.title = "Mail".into();
        item.key = Some(KeyData::OpenPgp {
            tsk,
            confirm: false,
        });
        let id = {
            let mut v = s.lock();
            let id = v.new_item_id(&mut OsRandom).unwrap();
            v.put_item(&mut OsRandom, &id, &item.to_bytes()).unwrap();
            hex(&id)
        };
        assert_eq!(
            s.item(id).unwrap().not_quantum_safe.is_some(),
            !post_quantum
        );
    }
    assert_eq!(manage::pgp_is_post_quantum(b"not a key"), None);
}

#[test]
fn openpgp_public_half() {
    use pgp::composed::{KeyType, SecretKeyParamsBuilder};
    use pgp::ser::Serialize;
    use vault_core::item::{ItemData, KeyData};

    let mut params = SecretKeyParamsBuilder::default();
    params
        .key_type(KeyType::Ed25519Legacy)
        .can_certify(true)
        .can_sign(true)
        .primary_user_id("Alex Example <alex@example.com>".into());
    let k = params.build().unwrap().generate(rand::rngs::OsRng).unwrap();
    let mut item = ItemData::default();
    item.title = "Mail".into();
    item.key = Some(KeyData::OpenPgp {
        tsk: k.to_bytes().unwrap(),
        confirm: false,
    });

    let nv = new_vault();
    let s = &nv.session;
    let id = {
        let mut v = s.lock();
        let id = v.new_item_id(&mut OsRandom).unwrap();
        v.put_item(&mut OsRandom, &id, &item.to_bytes()).unwrap();
        hex(&id)
    };
    // A classic key is labelled.
    assert!(
        s.item(id.clone())
            .unwrap()
            .not_quantum_safe
            .is_some_and(|w| w.contains("classic"))
    );
    let p = s.key_public(id).unwrap().unwrap();
    assert_eq!(p.kind, "OpenPGP");
    assert!(
        p.public_text
            .starts_with("-----BEGIN PGP PUBLIC KEY BLOCK-----")
    );
    assert_eq!(p.fingerprint.len(), 40);
    assert!(!p.public_text.contains("PRIVATE"));
}

#[test]
fn deleting_moves_to_the_trash_and_edits_keep_history() {
    let nv = new_vault();
    let s = &nv.session;
    let id = s
        .save_item(None, login("Mail", "mail.example.com"))
        .unwrap();
    let mut change = login("Mail", "mail.example.com");
    change.password = "a new password".into();
    s.save_item(Some(id.clone()), change).unwrap();
    // The history is not shown in the form.
    let detail = s.item(id.clone()).unwrap();
    assert!(detail.fields.iter().all(|f| !f.name.starts_with("Vault ")));

    s.delete_item(id.clone()).unwrap();
    assert!(s.items().is_empty());
    assert!(s.item(id).is_err());
}

/// Cloud sync against a real sync server: `wrangler dev` in server/sync
/// (CI's sync-server job), with `VAULT_SYNC_TEST_SERVER` (such as
/// http://127.0.0.1:8787) and `VAULT_SYNC_TEST_ADMIN` (its `ADMIN_KEY`).
/// Skipped when they are not set.
#[test]
fn phone_joins_cloud_sync_and_both_sides_merge() {
    let (Ok(server), Ok(admin)) = (
        std::env::var("VAULT_SYNC_TEST_SERVER"),
        std::env::var("VAULT_SYNC_TEST_ADMIN"),
    ) else {
        eprintln!("skipped: VAULT_SYNC_TEST_SERVER is not set");
        return;
    };
    use vault_cloud::{Fetched, JoinLink, Mailbox, Saved, Server};

    // The computer: a vault, its mailbox, and the file on the server.
    let computer = new_vault();
    let pc = &computer.session;
    pc.save_item(None, login("Example Bank", "bank.example.com"))
        .unwrap();
    let mailbox = vault_cloud::random_mailbox().unwrap();
    let token = vault_cloud::random_token().unwrap();
    Server::new(&server)
        .unwrap()
        .create(&mailbox, &admin, &token, "Laptop")
        .unwrap();
    let m = Mailbox::new(&server, &mailbox, &token, None).unwrap();
    assert_eq!(m.put(0, &pc.to_bytes().unwrap()).unwrap(), Saved::Saved(1));
    let link = JoinLink {
        server: server.clone(),
        mailbox: mailbox.clone(),
        ticket: m.ticket().unwrap().ticket,
        fingerprint: None,
        shared: false,
    }
    .to_link();

    // The phone joins with the link and opens the downloaded vault.
    let j = cloud_join(link.to_string(), "iPhone".into()).unwrap();
    assert_eq!(cloud_server(j.access.clone()), Some(server.clone()));
    let phone = LockedVault::new(j.file.unwrap())
        .unwrap()
        .unlock_password(PW.into(), 7)
        .unwrap();
    assert_eq!(phone.items().len(), 1);
    // The same link works only once.
    assert!(cloud_join(link.to_string(), "Second phone".into()).is_err());

    // Nothing new on either side: no upload.
    let r = phone
        .cloud_sync(j.access.clone(), j.version, false, None)
        .unwrap();
    assert!(!r.changed);
    assert_eq!(r.version, 1);

    // An item made on the phone reaches the computer.
    phone
        .save_item(None, login("Example Mail", "mail.example.com"))
        .unwrap();
    let r = phone
        .cloud_sync(j.access.clone(), Some(r.version), true, None)
        .unwrap();
    assert_eq!(r.version, 2);
    let Fetched::File(v, bytes) = m.get(None).unwrap() else {
        panic!("no file on the server")
    };
    assert_eq!(v, 2);
    assert!(pc.merge(bytes, None).unwrap().changed);
    assert_eq!(pc.items().len(), 2);

    // An item made on the computer reaches the phone, even when the phone
    // saved at the same time (the server refuses the stale save; the phone
    // reads, merges and saves again).
    pc.save_item(None, login("Example Shop", "shop.example.com"))
        .unwrap();
    assert_eq!(m.put(2, &pc.to_bytes().unwrap()).unwrap(), Saved::Saved(3));
    phone
        .save_item(None, login("Example News", "news.example.com"))
        .unwrap();
    let r = phone
        .cloud_sync(j.access.clone(), Some(2), true, None)
        .unwrap();
    assert!(r.changed);
    assert_eq!(phone.items().len(), 4);
    let Fetched::File(_, bytes) = m.get(None).unwrap() else {
        panic!("no file on the server")
    };
    pc.merge(bytes, None).unwrap();
    assert_eq!(pc.items().len(), 4);

    // Leaving cuts this phone off; the computer goes on.
    cloud_leave(j.access.clone()).unwrap();
    assert!(phone.cloud_sync(j.access, None, false, None).is_err());
    assert!(m.get(None).is_ok());
}

/// A newer version may save kinds of item or key this one does not know, as
/// passkeys will be (docs/passkeys.md). They stay out of sight and are kept
/// byte for byte through saves and merges.
#[test]
fn an_item_of_an_unknown_kind_is_hidden_and_kept() {
    let nv = new_vault();
    let s = &nv.session;
    let known = s.save_item(None, login("GitHub", "github.com")).unwrap();
    let mut newer = ItemData::new(ItemKind::Note, "From a newer version").to_bytes();
    newer[1] = 99; // The kind, after the schema tag.
    assert!(ItemData::from_bytes(&newer).is_err());
    let hidden = s.lock().new_item_id(&mut OsRandom).unwrap();
    s.lock().put_item(&mut OsRandom, &hidden, &newer).unwrap();

    let listed = |s: &VaultSession| s.items().into_iter().map(|i| i.id).collect::<Vec<_>>();
    assert_eq!(listed(s), std::slice::from_ref(&known));

    // Another device changes a known item; merging that copy keeps both.
    let copy = LockedVault::new(s.to_bytes().unwrap()).unwrap();
    let other = copy.unlock_password(PW.into(), 2).unwrap();
    other
        .save_item(Some(known.clone()), login("GitHub 2", "github.com"))
        .unwrap();
    s.merge(other.to_bytes().unwrap(), None).unwrap();

    assert_eq!(listed(s), [known]);
    assert_eq!(
        s.lock().get_item(&hidden).unwrap().as_slice(),
        newer.as_slice()
    );
    assert_eq!(s.lock().item_ids().count(), 2);
}

/// Passkeys are listed as their own kind, can't be edited, and a merge keeps
/// them.
#[test]
fn a_passkey_item_is_listed_not_edited_and_kept() {
    let nv = new_vault();
    let s = &nv.session;
    let known = s.save_item(None, login("GitHub", "github.com")).unwrap();
    let made = s
        .passkey_create(
            "example.com".into(),
            b"handle".to_vec(),
            "alex@example.com".into(),
            "Alex".into(),
            vec![],
            true,
        )
        .unwrap();
    let list = s.items();
    assert_eq!(list.len(), 2);
    let pk = list.iter().find(|i| i.id == made.item_id).unwrap();
    assert_eq!(
        (pk.kind, pk.subtitle.as_str()),
        (Kind::Passkey, "alex@example.com")
    );
    // One calm label: passkeys are ES256, which WebAuthn decides.
    assert!(
        s.item(made.item_id.clone())
            .unwrap()
            .not_quantum_safe
            .is_some_and(|w| w.contains("WebAuthn"))
    );
    assert!(
        s.save_item(Some(made.item_id.clone()), login("x", "example.com"))
            .is_err()
    );
    let mut typed = login("x", "example.com");
    typed.kind = Kind::Passkey;
    assert!(s.save_item(None, typed).is_err());

    // Another device changes a known item; merging that copy keeps both.
    let copy = LockedVault::new(s.to_bytes().unwrap()).unwrap();
    let other = copy.unlock_password(PW.into(), 2).unwrap();
    other
        .save_item(Some(known.clone()), login("GitHub 2", "github.com"))
        .unwrap();
    s.merge(other.to_bytes().unwrap(), None).unwrap();
    assert_eq!(s.items().len(), 2);
    assert_eq!(s.passkey_identities().len(), 1);
}

/// What the system passkey providers call: make, list, sign, refuse.
#[test]
fn passkeys_for_the_system_provider() {
    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::{DerSignature, VerifyingKey};
    use p256::pkcs8::DecodePublicKey;
    use sha2::{Digest, Sha256};

    let nv = new_vault();
    let s = &nv.session;
    let made = s
        .passkey_create(
            "Example.com".into(),
            b"user-1".to_vec(),
            "alex@example.com".into(),
            "Alex Example".into(),
            vec![],
            true,
        )
        .unwrap();
    // Already saved for this account: refused.
    assert!(
        s.passkey_create(
            "example.com".into(),
            b"user-1".to_vec(),
            "alex@example.com".into(),
            String::new(),
            vec![made.credential_id.clone()],
            true
        )
        .is_err()
    );
    assert!(
        s.passkey_create(
            "bad host!".into(),
            b"u".to_vec(),
            "a".into(),
            String::new(),
            vec![],
            true
        )
        .is_err()
    );

    let found = s.passkeys_for("example.com".into(), vec![]).unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].rp_id, "example.com");
    assert_eq!(found[0].user_handle, b"user-1");
    assert!(
        s.passkeys_for("example.com".into(), vec![vec![1, 2, 3]])
            .unwrap()
            .is_empty()
    );
    assert!(
        s.passkeys_for("example.org".into(), vec![])
            .unwrap()
            .is_empty()
    );

    let hash = Sha256::digest(b"{\"type\":\"webauthn.get\"}").to_vec();
    let signed = s
        .passkey_sign(
            made.item_id.clone(),
            "example.com".into(),
            hash.clone(),
            true,
        )
        .unwrap();
    assert_eq!(signed.credential_id, made.credential_id);
    assert_eq!(signed.authenticator_data[32] & 0x04, 0x04, "user verified");
    let key = VerifyingKey::from_public_key_der(&made.public_key).unwrap();
    let mut message = signed.authenticator_data.clone();
    message.extend_from_slice(&hash);
    key.verify(
        &message,
        &DerSignature::from_bytes(&signed.signature).unwrap(),
    )
    .unwrap();

    // Another website, or a short hash: refused.
    assert!(
        s.passkey_sign(made.item_id.clone(), "example.org".into(), hash, true)
            .is_err()
    );
    assert!(
        s.passkey_sign(made.item_id, "example.com".into(), vec![0; 5], true)
            .is_err()
    );
}

// ---- passkey extensions, CXF and related origins ---------------------------

mod passkey_extras {
    use super::*;
    use crate::passkeys::{PasskeyMade, related_origin_allowed};

    fn make(s: &VaultSession, rp: &str) -> PasskeyMade {
        s.passkey_create(
            rp.into(),
            b"user-1".to_vec(),
            "alex".into(),
            "Alex".into(),
            vec![],
            true,
        )
        .unwrap()
    }

    #[test]
    fn prf_is_stable_per_salt_and_tied_to_the_website() {
        let s = &new_vault().session;
        let made = make(s, "example.com");
        let a = s
            .passkey_prf(
                made.item_id.clone(),
                "example.com".into(),
                b"one".to_vec(),
                Some(b"two".to_vec()),
            )
            .unwrap();
        let b = s
            .passkey_prf(
                made.item_id.clone(),
                "example.com".into(),
                b"one".to_vec(),
                None,
            )
            .unwrap();
        assert_eq!(a.first, b.first);
        assert_ne!(a.first, a.second.clone().unwrap());
        assert_eq!(a.first.len(), 32);
        assert!(b.second.is_none());
        assert!(
            s.passkey_prf(made.item_id, "other.example".into(), b"one".to_vec(), None)
                .is_err()
        );
    }

    #[test]
    fn a_large_blob_is_kept_replaced_and_cleared() {
        let s = &new_vault().session;
        let made = make(s, "example.com");
        let rp = || "example.com".to_string();
        assert_eq!(
            s.passkey_large_blob(made.item_id.clone(), rp()).unwrap(),
            None
        );
        s.passkey_set_large_blob(made.item_id.clone(), rp(), b"hello".to_vec())
            .unwrap();
        assert_eq!(
            s.passkey_large_blob(made.item_id.clone(), rp()).unwrap(),
            Some(b"hello".to_vec())
        );
        s.passkey_set_large_blob(made.item_id.clone(), rp(), b"bye".to_vec())
            .unwrap();
        assert_eq!(
            s.passkey_large_blob(made.item_id.clone(), rp()).unwrap(),
            Some(b"bye".to_vec())
        );
        assert!(
            s.passkey_set_large_blob(made.item_id.clone(), rp(), vec![0; 4097])
                .is_err()
        );
        assert!(
            s.passkey_large_blob(made.item_id.clone(), "other.example".into())
                .is_err()
        );
        s.passkey_set_large_blob(made.item_id.clone(), rp(), vec![])
            .unwrap();
        assert_eq!(s.passkey_large_blob(made.item_id, rp()).unwrap(), None);
    }

    #[test]
    fn cxf_moves_a_passkey_between_vaults() {
        let a = &new_vault().session;
        let made = make(a, "example.com");
        a.passkey_set_large_blob(made.item_id.clone(), "example.com".into(), b"note".to_vec())
            .unwrap();
        let file = a.passkeys_export_cxf().unwrap();
        let doc: serde_json::Value = serde_json::from_str(&file).unwrap();
        assert_eq!(doc["version"]["major"], 1);
        assert_eq!(
            doc["accounts"][0]["items"][0]["credentials"][0]["type"],
            "passkey"
        );

        let b = &new_vault().session;
        let r = b.passkeys_import_cxf(file.clone()).unwrap();
        assert_eq!((r.imported, r.duplicates, r.skipped), (1, 0, 0));
        let got = b.passkeys_for("example.com".into(), vec![]).unwrap();
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].credential_id, made.credential_id);
        // The same private key answers the same PRF and signs.
        let id = got[0].item_id.clone();
        let (pa, pb) = (
            a.passkey_prf(
                made.item_id.clone(),
                "example.com".into(),
                b"s".to_vec(),
                None,
            )
            .unwrap(),
            b.passkey_prf(id.clone(), "example.com".into(), b"s".to_vec(), None)
                .unwrap(),
        );
        assert_eq!(pa.first, pb.first);
        assert_eq!(
            b.passkey_large_blob(id.clone(), "example.com".into())
                .unwrap(),
            Some(b"note".to_vec())
        );
        b.passkey_sign(id, "example.com".into(), vec![1; 32], true)
            .unwrap();
        // Importing twice adds nothing.
        let again = b.passkeys_import_cxf(file).unwrap();
        assert_eq!((again.imported, again.duplicates), (0, 1));
    }

    #[test]
    fn cxf_refuses_other_versions_and_counts_what_it_cannot_keep() {
        let s = &new_vault().session;
        assert!(s.passkeys_import_cxf("not json".into()).is_err());
        assert!(
            s.passkeys_import_cxf(r#"{"version":{"major":2,"minor":0},"accounts":[]}"#.into())
                .is_err()
        );
        let file = r#"{"version":{"major":1,"minor":0},"accounts":[{"items":[{"credentials":[
            {"type":"basic-auth","username":"x"},
            {"type":"passkey","credentialId":"AQID","rpId":"example.com","userHandle":"AQ","key":"AAAA"}]}]}]}"#;
        let r = s.passkeys_import_cxf(file.into()).unwrap();
        assert_eq!((r.imported, r.skipped), (0, 2));
        assert!(s.items().is_empty());
    }

    #[test]
    fn related_origins_need_the_website_to_list_them() {
        let doc = r#"{"origins":["https://example.co.uk","https://example.de","https://shop.example.fr"]}"#;
        let ok = |o: &str| related_origin_allowed(o.into(), "example.com".into(), doc.into());
        assert!(ok("https://example.co.uk"));
        assert!(ok("https://shop.example.fr"));
        assert!(!ok("https://example.fr"));
        assert!(!ok("https://other.example.org"));
        assert!(!ok("http://example.de"));
        // Not itself, and nothing without a list.
        assert!(!related_origin_allowed(
            "https://example.com".into(),
            "example.com".into(),
            doc.into()
        ));
        assert!(!related_origin_allowed(
            "https://example.de".into(),
            "example.com".into(),
            "{}".into()
        ));
        assert!(!related_origin_allowed(
            "https://example.de".into(),
            "example.com".into(),
            "nope".into()
        ));
    }

    #[test]
    fn related_origins_count_five_labels_at_most() {
        let list = ["one", "two", "three", "four", "five", "six"]
            .iter()
            .map(|l| format!("\"https://{l}.com\""))
            .collect::<Vec<_>>()
            .join(",");
        let doc = format!("{{\"origins\":[{list}]}}");
        let ok = |o: &str| related_origin_allowed(o.into(), "example.org".into(), doc.clone());
        assert!(ok("https://five.com"));
        assert!(!ok("https://six.com"));
    }
}


// ---- shared collections ---------------------------------------------------

mod shared_collections {
    use super::*;
    use vault_core::identity::Identity as SharingIdentity;

    fn dummy_device() -> vault_ipc::CloudDevice {
        vault_ipc::CloudDevice::from_text(
            "server=https://sync.example.test\nmailbox=abc\ndevice=0123456789abcdef\ntoken=not-a-real-token",
        )
        .unwrap()
    }

    /// A collection owned by someone else that `card`'s owner is a member of,
    /// listed in the session's own vault as the apps' join would.
    fn joined_collection(s: &VaultSession) -> (String, Vec<u8>, SharingIdentity) {
        let card = s.sharing_card(Some("Sam Example".into())).unwrap();
        let body = card.card.strip_prefix(CARD).unwrap();
        let bytes = data_encoding::BASE64URL_NOPAD
            .decode(body.as_bytes())
            .unwrap();
        let c: super::super::shared::CardForTests = postcard::from_bytes(&bytes).unwrap();
        let owner = SharingIdentity::from_seed([9; 32]);
        let mut v = Vault::new_collection(&mut OsRandom, &owner, "Alex Example", "Family").unwrap();
        v.add_member(&mut OsRandom, &owner, "Sam Example", &c.identity)
            .unwrap();
        let id = v.vault_id();
        let file = v.to_bytes(&mut OsRandom).unwrap();
        s.list_for_tests(id, owner.public().fingerprint(), "Family", dummy_device());
        (hex(&id), file, owner)
    }

    const CARD: &str = "svcard1.";

    #[test]
    fn a_card_names_the_person_and_is_stable() {
        let nv = new_vault();
        let s = &nv.session;
        assert!(s.sharing_card(None).is_err());
        let a = s.sharing_card(Some("  Sam Example ".into())).unwrap();
        let b = s.sharing_card(None).unwrap();
        assert_eq!(a.card, b.card);
        assert_eq!(a.name, "Sam Example");
        assert!(a.card.starts_with(CARD));
        assert_eq!(s.sharing_name().as_deref(), Some("Sam Example"));
    }

    #[test]
    fn a_member_reads_edits_and_reopens_a_collection() {
        let nv = new_vault();
        let s = &nv.session;
        let (id, file, _owner) = joined_collection(s);
        let info = s.shared_load(id.clone(), file).unwrap();
        assert_eq!(info.name, "Family");
        assert!(!info.owner);
        assert_eq!(info.error, None);
        assert_eq!(info.members.len(), 2);

        let item = s
            .shared_save_item(id.clone(), None, login("Streaming", "example.com"))
            .unwrap();
        assert_eq!(s.shared_items(id.clone()).unwrap().len(), 1);
        assert_eq!(
            s.shared_item(id.clone(), item.clone()).unwrap().title,
            "Streaming"
        );
        assert!(
            s.shared_totp(id.clone(), item.clone(), 59)
                .unwrap()
                .is_some()
        );
        // The own vault is untouched.
        assert!(s.items().is_empty());

        let stored = s.shared_bytes(id.clone()).unwrap();
        let list = s.shared_list();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].items, 1);
        // The stored copy opens again, as after the app restarts.
        let reopened = s.shared_load(id.clone(), stored).unwrap();
        assert_eq!(reopened.error, None);
        assert_eq!(reopened.items, 1);

        // Deleting puts it in the trash, which the list hides.
        s.shared_delete_item(id.clone(), item).unwrap();
        assert!(s.shared_items(id).unwrap().is_empty());
    }

    #[test]
    fn items_move_between_the_own_vault_and_a_collection() {
        let nv = new_vault();
        let s = &nv.session;
        let (id, file, _owner) = joined_collection(s);
        s.shared_load(id.clone(), file).unwrap();
        let mine = s.save_item(None, login("Rent", "example.org")).unwrap();
        s.shared_move_in(id.clone(), mine).unwrap();
        assert!(s.items().is_empty());
        let moved = s.shared_items(id.clone()).unwrap();
        assert_eq!(moved.len(), 1);
        s.shared_move_out(id.clone(), moved[0].id.clone()).unwrap();
        assert_eq!(s.items().len(), 1);
        assert!(s.shared_items(id).unwrap().is_empty());
    }

    #[test]
    fn a_copy_this_person_cannot_open_is_reported_not_trusted() {
        let nv = new_vault();
        let s = &nv.session;
        let (id, _file, owner) = joined_collection(s);
        // The same collection id but opened for someone who was never added.
        let stranger = SharingIdentity::from_seed([3; 32]);
        let mut other =
            Vault::new_collection(&mut OsRandom, &stranger, "Mallory", "Family").unwrap();
        let bytes = other.to_bytes(&mut OsRandom).unwrap();
        let info = s.shared_load(id.clone(), bytes).unwrap();
        assert!(info.error.is_some());
        assert!(s.shared_items(id).is_err());
        drop(owner);
    }

    #[test]
    fn an_owner_cannot_leave_from_a_phone() {
        let nv = new_vault();
        let s = &nv.session;
        let card = s.sharing_card(Some("Sam Example".into())).unwrap();
        let fp = unhex::<32>(&card.fingerprint).unwrap();
        s.list_for_tests([4; 16], fp, "Mine", dummy_device());
        assert!(s.shared_leave(hex(&[4; 16])).is_err());
        assert_eq!(s.shared_list().len(), 1);
    }

    /// `vaultd` writes these settings too; their bytes must not drift.
    #[test]
    fn identity_setting_bytes_are_stable() {
        let raw = postcard::to_allocvec(&super::super::shared::identity_setting_for_tests(
            [7; 32], "Sam",
        ))
        .unwrap();
        let mut want = vec![7u8; 32];
        want.push(3);
        want.extend_from_slice(b"Sam");
        assert_eq!(raw, want);
    }
}
