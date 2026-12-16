use super::*;
use sha2::{Digest, Sha256};

fn x(name: &str) -> [u8; 32] {
    Sha256::digest([b"vault/send-vector/".as_slice(), name.as_bytes()].concat()).into()
}

fn vector(key: &str) -> String {
    let t = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../vault-send/testdata/vector.txt"
    ))
    .unwrap();
    t.lines()
        .find_map(|l| l.strip_prefix(&format!("{key}=")))
        .unwrap()
        .to_string()
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}

fn b64(s: &str) -> Vec<u8> {
    // base64url without padding, enough for the vector.
    let mut out = Vec::new();
    let (mut acc, mut bits) = (0u32, 0);
    for c in s.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            _ => 63,
        } as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    out
}

fn derive(pass: Option<&str>) -> i32 {
    let (lk, id, salt) = (x("key"), x("id"), x("salt"));
    let p = pass.unwrap_or("");
    unsafe {
        vs_derive(
            lk.as_ptr(),
            id.as_ptr(),
            i32::from(pass.is_some()),
            p.as_ptr(),
            p.len(),
            salt.as_ptr(),
            65_536,
            3,
            1,
        )
    }
}

#[test]
fn abi_opens_the_shared_vector_and_refuses_wrong_input() {
    let blob = b64(&vector("blob"));
    let id = x("id");
    let pass = hex(&x("pass"))[..20].to_string();

    assert_eq!(derive(Some(&pass)), 0);
    let mut tok = [0u8; 32];
    assert_eq!(unsafe { vs_open_token(tok.as_mut_ptr()) }, 0);
    assert_eq!(hex(&tok), vector("open_token"));
    assert_eq!(
        unsafe { vs_open(blob.as_ptr(), blob.len(), id.as_ptr()) },
        0
    );
    let out = unsafe { std::slice::from_raw_parts(vs_result_ptr(), vs_result_len()) }.to_vec();
    assert_eq!(out[0], 0);
    let (nl, ml) = (
        u16::from_le_bytes([out[1], out[2]]) as usize,
        u16::from_le_bytes([out[3], out[4]]) as usize,
    );
    assert_eq!((nl, ml), (0, 10));
    assert_eq!(&out[5 + ml..], b"send vector plaintext");
    vs_clear();
    assert_eq!(vs_result_len(), 0);
    assert_eq!(
        unsafe { vs_open_token(tok.as_mut_ptr()) },
        8,
        "keys are gone"
    );
    assert_eq!(
        unsafe { vs_open(blob.as_ptr(), blob.len(), id.as_ptr()) },
        8
    );

    // Wrong passphrase: the commitment refuses.
    assert_eq!(derive(Some(&format!("{pass}x"))), 0);
    assert_eq!(
        unsafe { vs_open(blob.as_ptr(), blob.len(), id.as_ptr()) },
        5
    );
    // Out-of-bounds cost is refused before any stretching.
    let p = pass.as_bytes();
    let (lk, salt) = (x("key"), x("salt"));
    let bad = unsafe {
        vs_derive(
            lk.as_ptr(),
            id.as_ptr(),
            1,
            p.as_ptr(),
            p.len(),
            salt.as_ptr(),
            1024,
            3,
            1,
        )
    };
    assert_eq!(bad, 3);
    vs_clear();
}

#[test]
fn alloc_and_free_round_trip() {
    let p = vs_alloc(64);
    unsafe { vs_free(p, 64) };
}
