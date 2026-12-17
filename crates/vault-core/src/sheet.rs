//! The emergency sheet's shared text (docs/design/emergency-sheet.md 1).
//! The page model, PDF writer and QR code live in the `sheet` module of
//! `vault-gui`, which re-exports these; the CLI prints the same steps to
//! the terminal without depending on the GUI crate.

/// The sheet's title (emergency-sheet.md 1).
pub const TITLE: &str = "Secret Vault emergency sheet";

/// The warning box (emergency-sheet.md 1).
pub const WARNING: &str = "Anyone with this sheet and your vault file can open your vault. \
Keep it where you would keep cash or a passport.";

/// The restore steps in plain language (emergency-sheet.md 1).
pub const STEPS: [&str; 5] = [
    "1. Install Secret Vault from the official release page.",
    "2. Verify the download (see the release page's checksums and signatures).",
    "3. Get the vault file: your sync folder, a cloud join link, or a backup.",
    "4. Choose *Unlock with recovery code* and type the code below.",
    "5. Set a new master password.",
];
