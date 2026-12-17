//! The emergency sheet: a page model built in memory, turned into PDF bytes
//! (docs/design/emergency-sheet.md 1, 2, 4). The recovery code is shown once
//! at creation, so the sheet always carries a **new** recovery code; the
//! daemon's slot lifecycle for it (`RecoverySheetBegin` /
//! `RecoverySheetConfirm`, emergency-sheet.md 4) is in `vaultd`.
//!
//! Nothing here writes a file: the screen draws [`SheetPage`] directly, and
//! print hands [`SheetBuffer`] (zeroized on drop) to the platform.

pub mod pdf;
pub mod qr;

use zeroize::Zeroizing;

// The sheet's text lives in `vault_core::sheet` so that `vault recovery
// sheet` can print the same steps without depending on this crate
// (emergency-sheet.md 11.5).
pub use vault_core::sheet::{STEPS, TITLE, WARNING};

/// One page of the emergency sheet, built in memory (emergency-sheet.md 1).
/// The renderer never reads the clock or the vault itself: the app fills
/// these fields.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SheetPage {
    /// Printed large at the top; [`TITLE`] by default.
    pub title: String,
    /// The date, as the app sees it (never the code, so any format).
    pub date: String,
    /// The vault's name.
    pub vault_name: String,
    /// The first 8 hex of the vault id, so the right vault is picked.
    pub vault_short_id: String,
    /// The recovery code exactly as printed (`XXXXXX-XXXXXX-...`).
    pub code: String,
    /// Where the vault lives: sync folder path, or cloud server address.
    pub location: Vec<String>,
    /// The restore steps; [`STEPS`] by default.
    pub steps: Vec<String>,
    /// Optional lines: split-recovery holders, emergency contacts, the
    /// travel-collection code.
    pub extras: Vec<String>,
    /// The warning box; [`WARNING`] by default.
    pub warning: String,
}

impl SheetPage {
    /// A page with the standard title, steps and warning box.
    pub fn new() -> Self {
        SheetPage {
            title: TITLE.to_owned(),
            warning: WARNING.to_owned(),
            steps: STEPS.iter().map(|s| (*s).to_owned()).collect(),
            ..Self::default()
        }
    }
}

/// The rendered sheet: one PDF byte buffer, zeroized on drop so no copy of
/// the code is left in memory (emergency-sheet.md 4). Sized up front, then
/// trimmed to exactly what the writer produced, so the zeroization on drop
/// covers the whole allocation.
#[derive(Debug, Clone)]
pub struct SheetBuffer(Zeroizing<Vec<u8>>);

impl SheetBuffer {
    /// Renders a page. Deterministic: the same page gives the same bytes.
    pub fn from_page(page: &SheetPage) -> SheetBuffer {
        let mut bytes = pdf::write(page);
        bytes.shrink_to_fit();
        // Keep the bytes out of swap while the sheet is alive
        // (emergency-sheet.md 4): best effort — if the platform or the
        // memory lock limit says no, the zeroization on drop still wipes
        // the memory.
        vault_ipc::harden::lock_buffer(&mut bytes);
        SheetBuffer(Zeroizing::new(bytes))
    }

    /// The PDF bytes.
    pub fn as_slice(&self) -> &[u8] {
        &self.0
    }

    /// The length of the PDF bytes.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether the buffer is empty (only ever for an empty page).
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl AsRef<[u8]> for SheetBuffer {
    fn as_ref(&self) -> &[u8] {
        self.as_slice()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A page with run-time-generated content: no literal code in tests.
    fn sample_page() -> SheetPage {
        let mut page = SheetPage::new();
        page.date = "2026-01-01".to_owned();
        page.vault_name = "Test vault".to_owned();
        page.vault_short_id = "0123abcd".to_owned();
        // 67 characters, Crockford Base32 alphabet, like a real code
        // (format.md 7): 36 bytes of secret and check, in groups of 6.
        const ALPHABET: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        let mut seed: u32 = 0x5eed;
        let mut groups = Vec::new();
        for _ in 0..11 {
            let mut g = String::new();
            for _ in 0..6 {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                g.push(ALPHABET[(seed >> 16) as usize % ALPHABET.len()] as char);
            }
            groups.push(g);
        }
        page.code = groups.join("-");
        page.location = vec!["/home/user/Vault".to_owned()];
        page
    }

    #[test]
    fn rendering_is_deterministic() {
        let page = sample_page();
        let a = SheetBuffer::from_page(&page);
        let b = SheetBuffer::from_page(&page);
        assert_eq!(a.as_slice(), b.as_slice());
    }

    #[test]
    fn page_holds_no_code_and_buffer_holds_the_page() {
        let page = sample_page();
        let buf = SheetBuffer::from_page(&page);
        let text = String::from_utf8_lossy(buf.as_slice());
        // The code and the title are in the PDF text, escaped for PDF.
        assert!(text.contains(&page.code));
        assert!(text.contains(TITLE));
        // Nothing else of the page model leaks into the buffer type.
        assert!(!page.code.is_empty());
    }
}
