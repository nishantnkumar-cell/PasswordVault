//! TPM 2.0 on Windows, without administrator rights or a TPM driver of our own.
//!
//! New slots (`VWTPM2`) are sealed like on Linux: through TPM Base Services
//! (tbs.dll), which any user may call, `tpm2.rs` seals the slot's random
//! secret as a keyed-hash object under the storage key Windows keeps at
//! 0x81000001. The object's private part is protected by the TPM's own
//! symmetric key, so nothing in the vault file yields to a quantum computer.
//! With a PIN the object gets it as its authValue, and the TPM's
//! dictionary-attack lockout limits guesses. With PCR 7 it is bound to the
//! current Secure Boot state. The session that carries the secret and the
//! PIN is salted to the storage key (RSA-OAEP through CNG) and encrypted
//! both ways.
//!
//! Blob: `WIN_TPM_SEALED` || u16 LE public length || TPMT_PUBLIC ||
//! TPM2B_PRIVATE contents.
//!
//! Slots made before (`VWTPM1`) no longer unlock: their secret was wrapped
//! with RSA-OAEP to a TPM-bound RSA-2048 key whose public half is in the vault
//! file, so a quantum computer could unwrap it. They are refused with
//! [`OLD_WIN_TPM_REFUSED`]; setting up Windows Hello again makes a `VWTPM2` slot.
//!
//! Not exercised by automated tests on Windows: CI runners have no TPM
//! (`tpm2.rs` is tested against swtpm on Linux). Check a machine with
//! `cargo run -p vault-hw --example tpm-check`.

use std::ptr::{null, null_mut};

use vault_core::HwKey;
use windows_sys::Win32::Foundation::{
    TBS_E_ACCESS_DENIED, TBS_E_SERVICE_NOT_RUNNING, TBS_E_TPM_NOT_FOUND,
};
use windows_sys::Win32::Security::Cryptography::*;
use windows_sys::Win32::System::TpmBaseServices::*;
use windows_sys::core::HRESULT;

use super::tpm2::{self, RsaPublic};
use super::{
    HwResult, LINUX_TPM_HINT, MAC_SE_HINT, MAC_SE_MAGIC, OLD_WIN_TPM_REFUSED, Tpm, WIN_TPM_MAGIC,
    WIN_TPM_SEALED,
};

/// The machine's TPM, through TPM Base Services.
pub struct WinTpm;

/// A TPM Base Services context: commands go to the TPM as they are, and
/// the handles they create are this context's and freed with it.
struct Tbs(*mut core::ffi::c_void);

impl Tbs {
    fn open() -> HwResult<Tbs> {
        let mut params = TBS_CONTEXT_PARAMS2 {
            version: TBS_CONTEXT_VERSION_TWO,
            ..Default::default()
        };
        // includeTpm20
        params.Anonymous.asUINT32 = 1 << 2;
        let mut h = null_mut();
        // SAFETY: a valid parameter block and an out-pointer to a local.
        let r =
            unsafe { Tbsi_Context_Create((&params as *const TBS_CONTEXT_PARAMS2).cast(), &mut h) };
        tbs_check(r)?;
        Ok(Tbs(h))
    }
}

impl Drop for Tbs {
    fn drop(&mut self) {
        // SAFETY: a context this module opened.
        unsafe { Tbsip_Context_Close(self.0) };
    }
}

fn tbs_check(r: u32) -> HwResult<()> {
    if r == TBS_SUCCESS {
        return Ok(());
    }
    Err(match r as HRESULT {
        TBS_E_TPM_NOT_FOUND | TBS_E_SERVICE_NOT_RUNNING => {
            "TPM: no usable TPM 2.0 (check tpm.msc, or TPM in the firmware settings)".into()
        }
        TBS_E_ACCESS_DENIED => {
            "TPM: Windows refused this TPM command (a group policy may block it)".into()
        }
        _ => format!("TPM: TPM Base Services error 0x{r:08x}"),
    })
}

impl tpm2::Transport for Tbs {
    fn transact(&mut self, command: &[u8]) -> HwResult<Vec<u8>> {
        let mut out = vec![0u8; 4096];
        let mut len = out.len() as u32;
        // SAFETY: `command` and `out` are live for the call, `len` is `out`'s size.
        let r = unsafe {
            Tbsip_Submit_Command(
                self.0,
                TBS_COMMAND_LOCALITY_ZERO,
                TBS_COMMAND_PRIORITY_NORMAL,
                command.as_ptr(),
                command.len() as u32,
                out.as_mut_ptr(),
                &mut len,
            )
        };
        tbs_check(r)?;
        out.truncate(len as usize);
        Ok(out)
    }
}

/// RSA-OAEP (SHA-256, label "SECRET\0") to the storage key, through CNG.
fn encrypt_salt(k: &RsaPublic, salt: &[u8]) -> HwResult<Vec<u8>> {
    let e = k.e.to_be_bytes();
    let e = &e[e.iter().position(|&b| b != 0).unwrap_or(3)..];
    let header = BCRYPT_RSAKEY_BLOB {
        Magic: BCRYPT_RSAPUBLIC_MAGIC,
        BitLength: (k.n.len() * 8) as u32,
        cbPublicExp: e.len() as u32,
        cbModulus: k.n.len() as u32,
        cbPrime1: 0,
        cbPrime2: 0,
    };
    let mut blob = Vec::with_capacity(size_of::<BCRYPT_RSAKEY_BLOB>() + e.len() + k.n.len());
    // SAFETY: a plain repr(C) struct of u32s, read as its bytes.
    blob.extend_from_slice(unsafe {
        std::slice::from_raw_parts(
            (&header as *const BCRYPT_RSAKEY_BLOB).cast::<u8>(),
            size_of::<BCRYPT_RSAKEY_BLOB>(),
        )
    });
    blob.extend_from_slice(e);
    blob.extend_from_slice(&k.n);

    let ok = |what: &str, s: i32| {
        if s >= 0 {
            Ok(())
        } else {
            Err(format!("TPM salt {what}: error 0x{:08x}", s as u32))
        }
    };
    let mut alg: BCRYPT_ALG_HANDLE = null_mut();
    // SAFETY: out-pointer to a local.
    ok("open", unsafe {
        BCryptOpenAlgorithmProvider(&mut alg, BCRYPT_RSA_ALGORITHM, null(), 0)
    })?;
    let mut key: BCRYPT_KEY_HANDLE = null_mut();
    // SAFETY: `blob` is live; out-pointer to a local.
    let r = ok("import", unsafe {
        BCryptImportKeyPair(
            alg,
            null_mut(),
            BCRYPT_RSAPUBLIC_BLOB,
            &mut key,
            blob.as_ptr(),
            blob.len() as u32,
            0,
        )
    });
    let out = r.and_then(|()| {
        let label = b"SECRET\0";
        let pad = BCRYPT_OAEP_PADDING_INFO {
            pszAlgId: BCRYPT_SHA256_ALGORITHM,
            pbLabel: label.as_ptr().cast_mut(),
            cbLabel: label.len() as u32,
        };
        let mut out = vec![0u8; k.n.len()];
        let mut len = 0u32;
        // SAFETY: `salt`, `pad` and `out` outlive the call.
        ok("encrypt", unsafe {
            BCryptEncrypt(
                key,
                salt.as_ptr(),
                salt.len() as u32,
                (&pad as *const BCRYPT_OAEP_PADDING_INFO).cast(),
                null_mut(),
                0,
                out.as_mut_ptr(),
                out.len() as u32,
                &mut len,
                BCRYPT_PAD_OAEP,
            )
        })?;
        out.truncate(len as usize);
        Ok(out)
    });
    // SAFETY: handles from above, each freed once.
    unsafe {
        if !key.is_null() {
            BCryptDestroyKey(key);
        }
        BCryptCloseAlgorithmProvider(alg, 0);
    }
    out
}

fn client() -> HwResult<tpm2::Client<Tbs>> {
    tpm2::Client::new(Tbs::open()?, tpm2::WINDOWS_SRK, encrypt_salt)
}

/// The PIN as the sealed object's authValue: its UTF-8 bytes, as on Linux.
fn pin_bytes(pin: Option<&str>) -> Option<&[u8]> {
    pin.filter(|p| !p.is_empty()).map(str::as_bytes)
}

impl Tpm for WinTpm {
    fn seal(&self, secret: &[u8; 32], pin: Option<&str>, bind_pcr7: bool) -> HwResult<Vec<u8>> {
        let (public, private) = client()?.seal(secret, pin_bytes(pin), bind_pcr7)?;
        let mut blob = Vec::with_capacity(WIN_TPM_SEALED.len() + 2 + public.len() + private.len());
        blob.extend_from_slice(WIN_TPM_SEALED);
        blob.extend_from_slice(
            &u16::try_from(public.len())
                .map_err(|_| "TPM public too large")?
                .to_le_bytes(),
        );
        blob.extend_from_slice(&public);
        blob.extend_from_slice(&private);
        Ok(blob)
    }

    fn unseal(&self, blob: &[u8], pin: Option<&str>, bind_pcr7: bool) -> HwResult<HwKey> {
        if let Some(rest) = blob.strip_prefix(WIN_TPM_SEALED) {
            let (len, rest) = rest.split_at_checked(2).ok_or("TPM blob truncated")?;
            let len = u16::from_le_bytes([len[0], len[1]]) as usize;
            let (public, private) = rest.split_at_checked(len).ok_or("TPM blob truncated")?;
            return client()?.unseal(public, private, pin_bytes(pin), bind_pcr7);
        }
        Err(if blob.starts_with(WIN_TPM_MAGIC) {
            OLD_WIN_TPM_REFUSED
        } else if blob.starts_with(MAC_SE_MAGIC) {
            MAC_SE_HINT
        } else {
            LINUX_TPM_HINT
        }
        .into())
    }
}
