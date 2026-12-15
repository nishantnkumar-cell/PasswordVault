//! The recipient page's crypto: [`vault_send`] behind a plain C ABI, so the
//! page needs no generated glue and the build needs no crate beyond those of
//! `vault-core`. JavaScript allocates with `vs_alloc`, writes inputs into the
//! module's memory, calls, reads the result with `vs_result_ptr`/`vs_result_len`
//! and calls `vs_clear`. Single-threaded; the only state is the derived keys
//! and the result buffer, both wiped by `vs_clear`.
//!
//! The ABI is described in docs/design/secure-send.md 4.3 and tested natively
//! here and, against the built module, by `server/sync/test/page.test.mjs`.

use std::cell::RefCell;

use vault_send::{Argon, Error, Keys, Kind};
use zeroize::Zeroize;

#[derive(Default)]
struct State {
    keys: Option<Keys>,
    out: Vec<u8>,
}

thread_local! {
    static STATE: RefCell<State> = RefCell::new(State::default());
}

fn code(e: Error) -> i32 {
    match e {
        Error::Malformed => 1,
        Error::TooLarge => 2,
        Error::BadParams => 3,
        Error::Passphrase => 4,
        Error::WrongKey => 5,
        Error::Corrupt => 6,
        Error::Kdf => 7,
    }
}

/// Reserve `n` bytes of the module's memory for the caller to fill.
#[unsafe(no_mangle)]
pub extern "C" fn vs_alloc(n: usize) -> *mut u8 {
    let mut v = vec![0u8; n.max(1)];
    let p = v.as_mut_ptr();
    std::mem::forget(v);
    p
}

/// Wipe and release memory from [`vs_alloc`].
///
/// # Safety
/// `p` and `n` must be exactly what `vs_alloc(n)` returned and was given.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vs_free(p: *mut u8, n: usize) {
    // SAFETY: by the contract above this is the allocation `vs_alloc` leaked.
    let mut v = unsafe { Vec::from_raw_parts(p, n.max(1), n.max(1)) };
    v.zeroize();
}

/// Derive the keys. `pass_len` bytes at `pass` (UTF-8) when `has_pass` is not
/// zero, then `salt` (16 bytes) and the Argon2 cost; otherwise those are
/// ignored. Returns 0 or an error code (1 malformed, 3 bad params, 7 kdf).
///
/// # Safety
/// `link_key` points to 32 readable bytes, `send_id` to 16, `salt` to 16, and
/// `pass` to `pass_len` bytes (not read when `has_pass` is 0).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vs_derive(
    link_key: *const u8,
    send_id: *const u8,
    has_pass: i32,
    pass: *const u8,
    pass_len: usize,
    salt: *const u8,
    m_kib: u32,
    t: u32,
    p: u32,
) -> i32 {
    // SAFETY: lengths are the contract above.
    let (lk, id) = unsafe {
        (
            *(link_key as *const [u8; 32]),
            *(send_id as *const [u8; 16]),
        )
    };
    let pp = if has_pass != 0 {
        // SAFETY: as above.
        let (bytes, salt) = unsafe {
            (
                std::slice::from_raw_parts(pass, pass_len),
                *(salt as *const [u8; 16]),
            )
        };
        let Ok(s) = std::str::from_utf8(bytes) else {
            return 1;
        };
        Some((s.to_owned(), salt))
    } else {
        None
    };
    let cost = Argon { m_kib, t, p };
    let r = vault_send::derive(
        &lk,
        &id,
        pp.as_ref().map(|(s, salt)| (s.as_str(), salt, cost)),
    );
    let mut pp = pp;
    if let Some((s, _)) = pp.as_mut() {
        s.zeroize();
    }
    match r {
        Ok(k) => {
            STATE.with(|s| s.borrow_mut().keys = Some(k));
            0
        }
        Err(e) => code(e),
    }
}

/// Write the 32-byte open token (the proof) to `out`; returns 0, or 8 when no
/// keys have been derived.
///
/// # Safety
/// `out` points to 32 writable bytes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vs_open_token(out: *mut u8) -> i32 {
    STATE.with(|s| match &s.borrow().keys {
        Some(k) => {
            // SAFETY: the contract above.
            unsafe { std::ptr::copy_nonoverlapping(k.open_token().as_ptr(), out, 32) };
            0
        }
        None => 8,
    })
}

/// Check the commitment and decrypt `len` bytes at `blob` with the derived
/// keys. On 0 the result is `kind u8 (0 text, 1 file) || u16 LE name_len ||
/// u16 LE mime_len || name || mime || body`. Errors: 1 malformed, 5 wrong
/// key, 6 corrupt, 8 no keys.
///
/// # Safety
/// `blob` points to `len` readable bytes and `send_id` to 16.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn vs_open(blob: *const u8, len: usize, send_id: *const u8) -> i32 {
    // SAFETY: the contract above.
    let (blob, id) = unsafe {
        (
            std::slice::from_raw_parts(blob, len),
            *(send_id as *const [u8; 16]),
        )
    };
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        let Some(keys) = s.keys.as_ref() else {
            return 8;
        };
        match vault_send::open(blob, &id, keys) {
            Ok(o) => {
                s.out.zeroize();
                s.out.clear();
                s.out.push(u8::from(o.kind == Kind::File));
                s.out
                    .extend_from_slice(&(o.name.len() as u16).to_le_bytes());
                s.out
                    .extend_from_slice(&(o.mime.len() as u16).to_le_bytes());
                s.out.extend_from_slice(o.name.as_bytes());
                s.out.extend_from_slice(o.mime.as_bytes());
                s.out.extend_from_slice(&o.body);
                0
            }
            Err(e) => code(e),
        }
    })
}

/// Where the last result is.
#[unsafe(no_mangle)]
pub extern "C" fn vs_result_ptr() -> *const u8 {
    STATE.with(|s| s.borrow().out.as_ptr())
}

/// How long the last result is.
#[unsafe(no_mangle)]
pub extern "C" fn vs_result_len() -> usize {
    STATE.with(|s| s.borrow().out.len())
}

/// Forget the keys and wipe the result.
#[unsafe(no_mangle)]
pub extern "C" fn vs_clear() {
    STATE.with(|s| {
        let mut s = s.borrow_mut();
        s.keys = None;
        s.out.zeroize();
        s.out.clear();
    });
}

#[cfg(test)]
mod tests;
