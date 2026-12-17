# Emergency sheet

Status: **In progress** — the renderer (page model, PDF writer, QR), the
`RecoverySheetBegin`/`RecoverySheetConfirm` lifecycle, and
`vault recovery sheet` are built; the desktop-app flow is not yet. Index and
shared building blocks: [README.md](README.md).

A one-page printable sheet with a recovery code and the steps to get back
into the vault, made in memory, printed or copied by hand, and never written
to disk by Secret Vault. Where the operating system's print path writes it
somewhere, the app says so.

## 1. User-visible behaviour

- Settings → Recovery → **Make an emergency sheet** (or
  `vault recovery sheet`). Fresh factor proof required.
- The recovery code is shown once at creation and not stored (format.md 7),
  so a sheet always comes with a **new** recovery code: the app adds a new
  `Recovery` slot, renders the sheet, and only after the user confirms it
  removes the previous sheet's slot. Until then both codes work.
- Output choices, in this order:
  1. **Show on screen** to copy by hand (the safest: no printer, no spooler).
  2. **Print** through the system print dialog, with the caveats of section 6
     shown first.
  3. **Save as PDF** — only after a warning that this writes the code to a
     file; off by default, and the file name ends `-SECRET.pdf`.
- Before the old code is dropped the user must type back **two groups**
  chosen at random from the new code (catches a misprint, a printer that ran
  out of toner, or a code copied wrong).
- The sheet holds:
  - title "Secret Vault emergency sheet", the date, and the vault's
    **name and short id** (first 8 hex of `vault_id`) so the right vault is
    picked;
  - the **recovery code** in large monospaced groups, and a QR code of it;
  - **where the vault lives**: the sync folder path, or the cloud server
    address and that a join link is needed (never a device token or the admin
    key);
  - **restore steps** in plain language: install Secret Vault from the
    official release page, verify the download (reproducible-builds.md), get
    the vault file (sync folder, cloud join, backup), choose *Unlock with
    recovery code*, set a new master password;
  - optional lines: split-recovery holders' names (not their shares), the
    emergency contacts' names, the travel-collection recovery code
    (travel-mode.md 3.4) if the user ticks it;
  - a warning box: "Anyone with this sheet and your vault file can open your
    vault. Keep it where you would keep cash or a passport."
- Split shares for paper holders (recovery-split.md) use the same renderer,
  with a "share sheet" layout.

## 2. Data formats

The sheet is a page description built in memory, then turned into one of:

- **Screen**: drawn by the desktop app (GPUI) or phone app directly; no file.
- **Print**: a PDF byte buffer handed to the platform print API (section 4).
- **PDF file**: the same buffer, written only on explicit request.

PDF content (single page, A4 or Letter by locale):

```
%PDF-1.7, one page, fonts: the 14 standard Type 1 fonts only
(Helvetica, Courier-Bold) so nothing is embedded or fetched;
the QR code drawn as filled rectangles (vector, no image object);
no metadata dictionary except /Producer (Secret Vault), no /CreationDate,
no document ID, no JavaScript, no forms, no attachments, no compression filter
on the content stream (keeps the writer small and auditable).
```

The writer is a few hundred lines of Rust in the GUI crate's renderer
module (`pdf.rs`), with the `qrcode` crate already in `Cargo.lock` for the
matrix. No new crypto crates; no new dependencies.

QR payload: the recovery code text exactly as printed (`XXXXXX-XXXXXX-…`),
alphanumeric mode, error correction M.

## 3. Keys and labels

No new keys or labels. The recovery code is the existing format (format.md
7: 32-byte secret, 4-byte check with `vault/recovery-check/v1`, Crockford
Base32). The new slot is an ordinary `Recovery` slot.

## 4. Protocol (in-memory rendering)

1. `vaultd` makes the secret and the slot, returns the code to the client
   over the paired socket in a `Secret` buffer (zeroized on drop).
2. The client builds the page description and the PDF bytes in a
   `Zeroizing<Vec<u8>>` sized up front (no reallocation leaves copies), and
   `mlock`s it where the platform allows.
3. Print hand-off, per platform:
   - **Linux**: the PDF is sent to CUPS over IPP on its Unix socket
     (`/run/cups/cups.sock`) by the client itself, with
     `job-hold-until=no-hold`, `job-sheets=none`, and — where the CUPS
     server allows the attribute — no job retention. No temporary file. If the
     desktop portal print dialog is used instead (Flatpak, GNOME), the portal
     takes a file descriptor: the client passes a `memfd` (no path on disk).
   - **Windows**: the XPS print path (`IPrintDocumentPackageTarget`)
     streamed from memory; the spooler still writes `.SPL`/`.SHD` files
     (section 6).
   - **macOS**: `NSPrintOperation` with a view drawn in memory (PDFKit
     `PDFDocument(data:)`), no temporary file from the app.
   - **iOS**: `UIPrintInteractionController` with `printingItem` set to the
     in-memory `Data`.
   - **Android**: `PrintManager` with a `PrintDocumentAdapter` that writes
     the bytes to the descriptor the framework provides.
4. After hand-off, zeroize the buffer, the code string and the page model.
5. Confirmation step (type back two groups), then remove the old slot
   (format.md 6.3). Activity log entry "emergency sheet made" (no code).

## 5. Compatibility with older versions

Nothing new in the file: one more `Recovery` slot, one removed. Older
versions open the vault with the new code.

## 6. Platform caveats (shown to the user before printing)

| Where | What can keep a copy | What we do | What the user can do |
| --- | --- | --- | --- |
| Linux, CUPS | Spool files `/var/spool/cups/d*` until the job ends, kept longer if `PreserveJobFiles` is set (some distributions keep job files for a day **(verify per distro)**); job history `c*` (no content) | No temp file of ours; ask for no retention; show the CUPS setting | Use a USB printer; check `PreserveJobFiles No` |
| Windows spooler | `%SystemRoot%\System32\spool\PRINTERS\*.SPL` until printed; "Keep printed documents" printer option keeps them | Warn if the queue has "keep printed documents" on (readable through the print API) | Turn it off; prefer a direct USB printer |
| macOS | CUPS as on Linux; Preview is not involved | As Linux | As Linux |
| "Print to PDF" / "Microsoft Print to PDF" / "Save as PDF" printers | Writes a file wherever the user picks | Detect by printer name and warn that this is the same as saving a PDF | — |
| Network and office printers | Job sent over the network (IPP/LPD/raw 9100), often without TLS; many printers keep jobs on internal storage or in memory; "secure release" or "cloud" printers send the job to a vendor service | Warn for any non-local printer | Use a home USB printer or write by hand |
| Phones | Android print services are apps (often the printer vendor's) and may upload to a cloud service; iOS AirPrint goes to the printer directly | Warn on Android that the print service app receives the page | Write by hand |
| Screenshots, screen sharing, recording | The screen view | Ask the OS to exclude the window from capture where possible (`SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE)` on Windows, `NSWindow.sharingType = .none` on macOS, `FLAG_SECURE` on Android, `isSecureTextEntry` trick on iOS); Linux Wayland has no such API | Close screen sharing |
| Swap and hibernation | Pages of the buffer | `mlock` where allowed; zeroize promptly | Encrypted swap |
| Clipboard | Never used for the code; no "copy" button | — | — |

## 7. Threat model

| Actor | Attack | Protection | Residual risk |
| --- | --- | --- | --- |
| Finder of the sheet (A1 with the paper) | Opens the vault with the code and a vault file | Sheet carries no device token or admin key, so the finder must also get the file (stolen laptop, sync account). Warning box on the sheet | Finder with both: full access. Paper must be kept safe |
| A3 same-user malware during printing | Reads the PDF from the client's memory, or from the spooler | Short window; no file of ours | A3 can read the screen anyway; accepted as A3 |
| Printer, print server, vendor cloud | Keeps the job | Warnings, local printers preferred | Users who print on office printers |
| A6 quantum | — | Recovery code and slot are symmetric | None |
| Misprint | Unusable sheet | Type-back of two groups before the old slot goes | Damage to the paper later (advise two copies in two places) |

## 8. Quantum safety

The sheet carries a 256-bit symmetric secret. The recovery slot uses
HKDF-SHA256 and XChaCha20-Poly1305. Nothing public-key is involved.

## 9. Failure and recovery cases

| Case | Behaviour |
| --- | --- |
| Print fails or is cancelled | The new slot stays; the old one stays too; "Try again" or "Show on screen" |
| User closes the app before confirming | Both slots stay; the next unlock reminds "you have an unconfirmed emergency sheet" and lists both slots with dates |
| Type-back fails three times | Offer to show the code again (once), else abandon: remove the new slot |
| 32-slot limit reached | Refuse with a list of slots to remove |

## 10. Tests

- PDF writer: output is byte-identical for a fixed input (golden file with a
  dummy code), parses with `qpdf --check` and `pdftotext` in CI, has no
  `/CreationDate`, `/ID`, `/JS`, `/EmbeddedFile`.
- QR decodes back to the code (decoder in a test-only dependency or an
  external tool in CI).
- No file is created: run the print path against a fake CUPS socket inside a
  temporary directory watched with inotify (Linux test), and assert no new
  files outside it.
- Slot lifecycle: new slot added, old removed only after confirmation; both
  open the vault in between.
- Buffer zeroization: unit test that the buffer type zeroes on drop.

## 11. Implementation plan

1. **Renderer** — `crates/vault-gui/src/sheet/{mod.rs,pdf.rs,qr.rs}` (new):
   page model, PDF writer, QR from `qrcode`; golden-file tests. Shared by
   recovery-split printed shares.
2. **Slot lifecycle in vaultd** — `RecoverySheetBegin`/`RecoverySheetConfirm`
   in `crates/vault-ipc/src/lib.rs` and `crates/vaultd/src/daemon.rs`.
3. **Linux print** — IPP over the CUPS socket and the portal path, in
   `crates/vault-gui/src/sheet/print_linux.rs`.
4. **Windows and macOS print** — `print_windows.rs`, `print_macos.rs`;
   capture exclusion for the window.
5. **CLI** — `vault recovery sheet` prints the code and steps to the terminal
   only (no PDF), with a warning about scrollback.
6. **Phones** — `mobile/ios`, `mobile/android` print and capture flags.

## 12. Open questions

- Should the sheet include **split shares for the owner themself**, for
  example one share kept at home, making recovery need the sheet plus one
  trusted person?
- Is a QR code of the recovery code wanted? It makes typing easier and
  copying by phone camera easier too (for a thief as much as the owner).
- Should "Save as PDF" exist at all?

Decided (README.md): QR code included; Save as PDF only after a warning.
