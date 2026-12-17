//! A small PDF writer for the emergency sheet (emergency-sheet.md 2): one
//! page, the 14 standard Type 1 fonts only (Helvetica, Courier-Bold), the QR
//! code as filled rectangles, no metadata except `/Producer`, no
//! `/CreationDate`, no document id, no filters. A few hundred lines, so the
//! whole file stays auditable. Deterministic: the same page gives the same
//! bytes.

use super::{SheetPage, qr};

/// A4 in points. The locale choice (A4 or Letter, emergency-sheet.md 2) is
/// the app's: it can rewrite [`MediaBox`] before rendering, but the layout
/// below fits both.
const PAGE: (f32, f32) = (595.0, 842.0);

/// Margin in points.
const MARGIN: f32 = 50.0;

/// Writes the page as one PDF 1.7 file, in memory.
pub fn write(page: &SheetPage) -> Vec<u8> {
    // Sized up front (emergency-sheet.md 4): the QR alone is a few hundred
    // rectangle operations, text a few hundred more.
    let mut out = Vec::with_capacity(32 << 10);
    let content = content_stream(page);

    out.extend_from_slice(b"%PDF-1.7\n");
    // Byte offsets of every object, for the xref table.
    let mut offsets = Vec::with_capacity(8);

    // 1: catalog.
    offsets.push(out.len());
    out.extend_from_slice(b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n");
    // 2: page tree.
    offsets.push(out.len());
    out.extend_from_slice(b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n");
    // 3: the one page.
    offsets.push(out.len());
    out.extend_from_slice(b"3 0 obj\n<< /Type /Page /Parent 2 0 R ");
    out.extend_from_slice(format!("/MediaBox [0 0 {} {}] ", PAGE.0, PAGE.1).as_bytes());
    out.extend_from_slice(
        b"/Resources << /Font << /F1 5 0 R /F2 6 0 R >> >> /Contents 4 0 R >>\nendobj\n",
    );
    // 4: the content stream, uncompressed (emergency-sheet.md 2).
    offsets.push(out.len());
    out.extend_from_slice(b"4 0 obj\n<< /Length ");
    out.extend_from_slice(content.len().to_string().as_bytes());
    out.extend_from_slice(b" >>\nstream\n");
    out.extend_from_slice(content.as_bytes());
    out.extend_from_slice(b"\nendstream\nendobj\n");
    // 5, 6: the two standard fonts, nothing embedded.
    offsets.push(out.len());
    out.extend_from_slice(
        b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica \
/Encoding /WinAnsiEncoding >>\nendobj\n",
    );
    offsets.push(out.len());
    out.extend_from_slice(
        b"6 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Courier-Bold \
/Encoding /WinAnsiEncoding >>\nendobj\n",
    );
    // 7: the only metadata (emergency-sheet.md 2): who wrote it.
    offsets.push(out.len());
    out.extend_from_slice(b"7 0 obj\n<< /Producer (Secret Vault) >>\nendobj\n");

    // The cross-reference table.
    let xref = out.len();
    out.extend_from_slice(b"xref\n0 8\n0000000000 65535 f \n");
    for off in offsets {
        out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    // No /ID, no /CreationDate, no /Info beyond the producer (emergency-sheet.md 2).
    out.extend_from_slice(b"trailer\n<< /Size 8 /Root 1 0 R /Info 7 0 R >>\nstartxref\n");
    out.extend_from_slice(format!("{xref}\n%%EOF\n").as_bytes());
    out
}

/// The content stream: text and QR rectangles, laid out top-down.
fn content_stream(page: &SheetPage) -> String {
    let mut s = String::with_capacity(16 << 10);
    let mut y = PAGE.1 - MARGIN;

    // Title, then date and vault, then the code in large monospaced groups.
    text(&mut s, MARGIN, y, "F1", 20.0, &page.title);
    y -= 28.0;
    text(
        &mut s,
        MARGIN,
        y,
        "F1",
        11.0,
        &format!(
            "{}  -  {} ({})",
            page.date, page.vault_name, page.vault_short_id
        ),
    );
    y -= 40.0;
    text(&mut s, MARGIN, y, "F2", 18.0, &page.code);
    y -= 34.0;

    // The QR code of the code text, as filled rectangles (vector, no image
    // object): modules outside the quiet zone, 3 points each.
    if let Ok(code) = qr::encode(&page.code) {
        let module = 3.0f32;
        let width = code.width() as f32 * module;
        s.push_str(&qr::pdf_rects(&code, MARGIN, y, module));
        y -= width + 16.0;
    }

    // Where the vault lives.
    if !page.location.is_empty() {
        text(&mut s, MARGIN, y, "F1", 12.0, "Where the vault lives:");
        y -= 18.0;
        for line in &page.location {
            text(&mut s, MARGIN + 12.0, y, "F1", 11.0, line);
            y -= 15.0;
        }
        y -= 8.0;
    }

    // Restore steps.
    text(&mut s, MARGIN, y, "F1", 12.0, "Restore steps:");
    y -= 18.0;
    for step in &page.steps {
        text(&mut s, MARGIN + 12.0, y, "F1", 11.0, step);
        y -= 15.0;
    }
    y -= 8.0;

    // Optional lines: split-recovery holders, emergency contacts, travel code.
    for extra in &page.extras {
        text(&mut s, MARGIN + 12.0, y, "F1", 11.0, extra);
        y -= 15.0;
    }
    if !page.extras.is_empty() {
        y -= 8.0;
    }

    // The warning box.
    let lines = wrap(&page.warning, 78);
    let box_h = 14.0 + lines.len() as f32 * 15.0;
    let top = y;
    s.push_str(&format!(
        "{} {} {} {} re S\n",
        MARGIN - 8.0,
        top - box_h,
        PAGE.0 - 2.0 * MARGIN + 16.0,
        box_h
    ));
    let mut by = top - 18.0;
    for line in &lines {
        text(&mut s, MARGIN, by, "F2", 11.0, line);
        by -= 15.0;
    }
    s
}

/// One text run: `Tf`, `Td`, `Tj`, `ET`.
fn text(s: &mut String, x: f32, y: f32, font: &str, size: f32, t: &str) {
    s.push_str(&format!("BT /{font} {size} Tf {x} {y} Td ("));
    escape(s, t);
    s.push_str(") Tj ET\n");
}

/// Appends `t` to `s`, escaped for a PDF literal string.
fn escape(s: &mut String, t: &str) {
    for ch in t.chars() {
        match ch {
            '\\' => s.push_str("\\\\"),
            '(' => s.push_str("\\("),
            ')' => s.push_str("\\)"),
            c => s.push(c),
        }
    }
}

/// Greedy word wrap, for the warning box only.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let mut line = String::new();
    for word in text.split_whitespace() {
        if !line.is_empty() && line.len() + 1 + word.len() > width {
            lines.push(std::mem::take(&mut line));
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    if !line.is_empty() {
        lines.push(line);
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sheet::SheetPage;

    fn sample_page() -> SheetPage {
        let mut page = SheetPage::new();
        page.date = "2026-01-01".to_owned();
        page.vault_name = "Test (vault)".to_owned(); // parentheses: escaping
        page.vault_short_id = "0123abcd".to_owned();
        page.code = "AAAAAA-BBBBBB-CCCCCC".to_owned();
        page.location = vec!["/home/user/Vault".to_owned()];
        page
    }

    #[test]
    fn output_is_well_formed() {
        let bytes = write(&sample_page());
        let text = String::from_utf8(bytes.clone()).unwrap();
        assert!(text.starts_with("%PDF-1.7\n"));
        assert!(text.ends_with("%%EOF\n"));
        // No forbidden metadata (emergency-sheet.md 2).
        for forbidden in ["/CreationDate", "/ID", "/JS", "/EmbeddedFile", "/Filter"] {
            assert!(!text.contains(forbidden), "found {forbidden}");
        }
        assert!(text.contains("/Producer (Secret Vault)"));
        // Every xref offset points at its object.
        let xref = text.find("\nxref\n").unwrap();
        let startxref: usize = text[text.rfind("startxref\n").unwrap() + 10..]
            .lines()
            .next()
            .unwrap()
            .trim()
            .parse()
            .unwrap();
        assert_eq!(xref + 1, startxref);
        let entries: Vec<&str> = text[xref..].lines().skip(3).take(8).collect();
        assert_eq!(entries[0], "0000000000 65535 f ");
        for (n, entry) in entries.iter().skip(1).enumerate() {
            let off: usize = entry[..10].parse().unwrap();
            assert!(text[off..].starts_with(&format!("{} 0 obj", n + 1)));
            assert!(entry.ends_with(" 00000 n "));
        }
        // The stream length matches the bytes between the markers.
        let head = "4 0 obj\n<< /Length ";
        let l = text.find(head).unwrap() + head.len();
        let e = text[l..].find(" >>\nstream\n").unwrap() + l;
        let len: usize = text[l..e].parse().unwrap();
        let s = e + " >>\nstream\n".len();
        assert!(bytes[s..].starts_with(b"BT /F1 20 Tf"));
        assert_eq!(&bytes[s + len..s + len + 1], b"\n");
    }

    #[test]
    fn contains_the_code_and_the_title() {
        let page = sample_page();
        let text = String::from_utf8(write(&page)).unwrap();
        assert!(text.contains(&page.code));
        assert!(text.contains("Secret Vault emergency sheet"));
        // The parentheses in the vault name are escaped.
        assert!(text.contains("Test \\(vault\\)"));
        // The QR code is drawn as rectangles, not an image.
        assert!(text.contains(" re f\n") || text.contains(" re f"));
        assert!(!text.contains("/Image"));
    }

    #[test]
    fn fixed_input_gives_the_same_bytes() {
        // Golden-style: byte-identical for a fixed input (emergency-sheet.md 10).
        let page = sample_page();
        assert_eq!(write(&page), write(&page));
    }
}
