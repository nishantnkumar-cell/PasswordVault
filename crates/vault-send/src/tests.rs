use super::*;

/// Inputs are derived at run time from a name, never written down as literals
/// (docs/design/secure-send.md 9; the node test uses the same recipe).
fn x(name: &str) -> [u8; 32] {
    Sha256::digest([b"vault/send-vector/".as_slice(), name.as_bytes()].concat()).into()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn phrase() -> String {
    hex(&x("pass"))[..20].to_string()
}

fn input<'a>(pp: Option<&'a str>, content: Content<'a>) -> SealInput<'a> {
    SealInput {
        send_id: x("id")[..16].try_into().unwrap(),
        link_key: x("key"),
        passphrase: pp,
        salt: x("salt")[..16].try_into().unwrap(),
        argon: Argon::DEFAULT,
        nonce: x("nonce")[..24].try_into().unwrap(),
        content,
    }
}

fn text(body: &[u8]) -> Content<'_> {
    Content {
        kind: Kind::Text,
        name: "",
        mime: "text/plain",
        body,
    }
}

#[test]
fn round_trip_without_passphrase() {
    let i = input(None, text(b"hello"));
    let s = seal(&i).unwrap();
    assert_eq!(s.blob.len(), HEADER_LEN + 1024 + 16, "padded to 1 KiB");
    assert!(!header_info(&s.blob).unwrap().has_passphrase);
    let o = open_with(&s.blob, &i.send_id, &i.link_key, None).unwrap();
    assert_eq!(
        (o.kind, o.body.as_slice()),
        (Kind::Text, b"hello".as_slice())
    );
}

#[test]
fn round_trip_with_passphrase_and_nfc() {
    let composed = format!("{}\u{e9}", phrase());
    let decomposed = format!("{}e\u{301}", phrase());
    let i = input(Some(&composed), text(b"hidden"));
    let s = seal(&i).unwrap();
    let h = header_info(&s.blob).unwrap();
    assert!(h.has_passphrase);
    assert_eq!(h.argon, Argon::DEFAULT);
    let o = open_with(&s.blob, &i.send_id, &i.link_key, Some(&decomposed)).unwrap();
    assert_eq!(&*o.body, b"hidden");
}

#[test]
fn wrong_passphrase_key_or_id_is_refused_by_the_commitment() {
    let p = phrase();
    let i = input(Some(&p), text(b"x"));
    let s = seal(&i).unwrap();
    let other = format!("{p}!");
    assert_eq!(
        open_with(&s.blob, &i.send_id, &i.link_key, Some(&other)).err(),
        Some(Error::WrongKey)
    );
    assert_eq!(
        open_with(&s.blob, &i.send_id, &i.link_key, None).err(),
        Some(Error::Passphrase)
    );
    assert_eq!(
        open_with(&s.blob, &i.send_id, &x("other"), Some(&p)).err(),
        Some(Error::WrongKey)
    );
    let mut id = i.send_id;
    id[0] ^= 1;
    assert_eq!(
        open_with(&s.blob, &id, &i.link_key, Some(&p)).err(),
        Some(Error::WrongKey)
    );
    // A passphrase given where none is set.
    let plain = seal(&input(None, text(b"x"))).unwrap();
    assert_eq!(
        open_with(&plain.blob, &i.send_id, &i.link_key, Some(&p)).err(),
        Some(Error::Passphrase)
    );
}

#[test]
fn open_token_needs_link_key_and_passphrase_and_is_not_the_content_key() {
    let p = phrase();
    let a = seal(&input(Some(&p), text(b"x"))).unwrap();
    let b = seal(&input(None, text(b"x"))).unwrap();
    assert_ne!(*a.open_token, *b.open_token);
    let again = seal(&input(Some(&p), text(b"y"))).unwrap();
    assert_eq!(
        *a.open_token, *again.open_token,
        "token depends on keys, not content"
    );
    let i = input(Some(&p), text(b"x"));
    let keys = derive(&i.link_key, &i.send_id, Some((&p, &i.salt, i.argon))).unwrap();
    assert_eq!(keys.open_token(), &*a.open_token);
    assert_ne!(*keys.key, *keys.open_token);
    let mut link = i.link_key;
    link[5] ^= 1;
    let k2 = derive(&link, &i.send_id, Some((&p, &i.salt, i.argon))).unwrap();
    assert_ne!(k2.open_token(), keys.open_token());
}

#[test]
fn tampering_is_detected() {
    let i = input(None, text(b"x"));
    let s = seal(&i).unwrap();
    for pos in [HEADER_LEN, HEADER_LEN + 7, s.blob.len() - 1] {
        let mut b = s.blob.clone();
        b[pos] ^= 1;
        assert_eq!(
            open_with(&b, &i.send_id, &i.link_key, None).err(),
            Some(Error::Corrupt),
            "ciphertext byte {pos}"
        );
    }
    let mut b = s.blob.clone();
    b[64] ^= 1; // commit
    assert_eq!(
        open_with(&b, &i.send_id, &i.link_key, None).err(),
        Some(Error::WrongKey)
    );
    let mut b = s.blob.clone();
    b[40] ^= 1; // nonce: the commitment no longer matches
    assert_eq!(
        open_with(&b, &i.send_id, &i.link_key, None).err(),
        Some(Error::WrongKey)
    );
    for (pos, v) in [(0, 0u8), (9, 1), (8, 2), (12, 1), (28, 1)] {
        let mut b = s.blob.clone();
        b[pos] = v;
        assert_eq!(
            open_with(&b, &i.send_id, &i.link_key, None).err(),
            Some(Error::Malformed),
            "header byte {pos}"
        );
    }
    assert_eq!(
        header_info(&s.blob[..MIN_BLOB - 1]).err(),
        Some(Error::Malformed)
    );
}

#[test]
fn argon_bounds_are_checked_before_any_work() {
    let p = phrase();
    let i = input(Some(&p), text(b"x"));
    let mut s = seal(&i).unwrap().blob;
    for (off, v) in [
        (28usize, 1024u32),
        (28, 262_145),
        (32, 0),
        (32, 11),
        (36, 0),
        (36, 5),
    ] {
        let mut b = s.clone();
        b[off..off + 4].copy_from_slice(&v.to_le_bytes());
        assert_eq!(header_info(&b).err(), Some(Error::BadParams), "{off} {v}");
        assert_eq!(
            open_with(&b, &i.send_id, &i.link_key, Some(&p)).err(),
            Some(Error::BadParams)
        );
    }
    s[28..32].copy_from_slice(&262_144u32.to_le_bytes());
    assert!(header_info(&s).is_ok());
    let mut bad = i;
    bad.argon.m_kib = 4096;
    assert_eq!(seal(&bad).err(), Some(Error::BadParams));
}

#[test]
fn padding_hides_length_and_limits_hold() {
    let a = seal(&input(None, text(b"a"))).unwrap().blob.len();
    let b = seal(&input(None, text(&[b'b'; 900]))).unwrap().blob.len();
    assert_eq!(a, b);
    let big = vec![9u8; MAX_BODY];
    let f = Content {
        kind: Kind::File,
        name: "report.pdf",
        mime: "application/pdf",
        body: &big,
    };
    let s = seal(&input(None, f)).unwrap();
    assert!(s.blob.len() <= MAX_BLOB);
    let i = input(None, text(b""));
    let o = open_with(&s.blob, &i.send_id, &i.link_key, None).unwrap();
    assert_eq!(
        (o.kind, o.name.as_str(), o.body.len()),
        (Kind::File, "report.pdf", MAX_BODY)
    );
    let over = vec![0u8; MAX_BODY + 1];
    assert_eq!(seal(&input(None, text(&over))).err(), Some(Error::TooLarge));
    let name = "n".repeat(MAX_NAME + 1);
    let c = Content {
        kind: Kind::File,
        name: &name,
        mime: "",
        body: b"",
    };
    assert_eq!(seal(&input(None, c)).err(), Some(Error::TooLarge));
}

#[test]
fn link_round_trip_and_rejects() {
    let l = Link {
        server: "https://vault-sync.example.workers.dev".into(),
        send_id: x("id")[..16].try_into().unwrap(),
        link_key: x("key"),
        passphrase: true,
    };
    let u = l.to_url();
    assert!(u.ends_with(".p") && u.contains("/s/") && u.contains("#1."));
    assert_eq!(Link::parse(&u).unwrap(), l);
    let plain = Link {
        passphrase: false,
        ..l.clone()
    };
    assert_eq!(Link::parse(&plain.to_url()).unwrap(), plain);
    for (n, bad) in [
        u.replace("#1.", "#2."),
        u.replace("https", "http"),
        u.split('#').next().unwrap().to_string(),
        format!("{u}.x"),
        u.replace(".p", ".q"),
        u.replace("#1.", "#1.AA"),
    ]
    .iter()
    .enumerate()
    {
        assert!(Link::parse(bad).is_err(), "bad link number {n}");
    }
}

#[test]
fn shared_vector() {
    let p = phrase();
    let i = input(Some(&p), text(b"send vector plaintext"));
    let s = seal(&i).unwrap();
    let got = format!(
        "# Secure send vector. x(n) = SHA-256(\"vault/send-vector/\" || n); send_id = x(id)[0..16], link_key = x(key),\n\
         # salt = x(salt)[0..16], nonce = x(nonce)[0..24], passphrase = hex(x(pass))[0..20], argon = 65536/3/1,\n\
         # plaintext = text, mime text/plain, body \"send vector plaintext\".\n\
         open_token={}\nopen_hash={}\nblob={}\n",
        hex(&*s.open_token),
        open_hash_hex(&s.open_token),
        BASE64URL_NOPAD.encode(&s.blob)
    );
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/vector.txt");
    if std::env::var_os("VAULT_SEND_REGEN").is_some() {
        std::fs::write(path, &got).unwrap();
    }
    assert_eq!(
        std::fs::read_to_string(path).unwrap().replace("\r\n", "\n"),
        got
    );
}
