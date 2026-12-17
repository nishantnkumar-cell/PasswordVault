//! The QR code of the recovery code (emergency-sheet.md 2): the code text
//! exactly as printed, alphanumeric mode, error correction M, from the
//! existing `qrcode` crate. The PDF writer draws the module matrix as filled
//! rectangles; the tests decode it back with a small decoder of their own.

use qrcode::{Color, EcLevel, QrCode};

/// The QR code of `text` (the recovery code exactly as printed), error
/// correction M (emergency-sheet.md 2).
pub fn encode(text: &str) -> qrcode::QrResult<QrCode> {
    QrCode::with_error_correction_level(text.as_bytes(), EcLevel::M)
}

/// Appends PDF operators drawing the QR code of `code` as filled black
/// rectangles, `module` points per module, with its top-left corner at
/// (`x`, `y`) in PDF coordinates (y grows up, so the code hangs down from
/// `y`). The quiet zone is left to the paper.
pub fn pdf_rects(code: &QrCode, x: f32, y: f32, module: f32) -> String {
    let width = code.width();
    let colors = code.to_colors();
    let mut s = String::with_capacity(width * width * 4);
    for (i, color) in colors.iter().enumerate() {
        if *color != Color::Dark {
            continue;
        }
        let row = i / width;
        let col = i % width;
        // PDF y grows up: the row below `y` is drawn at `y - (row + 1) * module`.
        s.push_str(&format!(
            "{} {} {} {} re f\n",
            x + col as f32 * module,
            y - (row as f32 + 1.0) * module,
            module,
            module
        ));
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use qrcode::EcLevel;

    /// The alphanumeric character set of a QR code, in value order.
    const ALPHANUM: &[u8; 45] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:";

    /// Data codewords per block and block count, error correction M,
    /// versions 1 to 6 (the sizes a recovery code fits in). Copied from the
    /// ISO 18004 block table the `qrcode` crate encodes with.
    const BLOCKS_M: [(usize, usize); 6] = [(16, 1), (28, 1), (44, 1), (32, 2), (43, 2), (27, 4)];

    /// Total codewords (data + error correction), versions 1 to 6.
    const TOTAL_CODEWORDS: [usize; 6] = [26, 44, 70, 100, 134, 172];

    /// A run-time-generated recovery code: Crockford Base32 groups, like
    /// format.md 7. Never a literal, so a typo in the test fails loudly.
    fn sample_code() -> String {
        const ALPHABET: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
        let mut seed: u64 = 0x1234_5678_9abc_def0;
        let mut groups = Vec::new();
        for _ in 0..11 {
            let mut g = String::new();
            for _ in 0..6 {
                seed = seed
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                g.push(ALPHABET[(seed >> 33) as usize % ALPHABET.len()] as char);
            }
            groups.push(g);
        }
        groups.join("-")
    }

    /// The (error correction, mask) of a code, read from its format info
    /// and checked against the BCH(15,5) code. Bit 0 of the 15-bit format
    /// info sits at row 0, column 8; bit 14 at row 8, column 0 (the same
    /// placement the `qrcode` crate writes with).
    fn format(grid: &[Vec<bool>]) -> (u8, u8) {
        let mut value = 0u32;
        for i in 0..15u32 {
            // Bit i (0 = least significant) of the format info.
            let (r, c) = match i {
                0..=5 => (i as usize, 8usize),
                6 => (7, 8),
                7 => (8, 8),
                8 => (8, 7),
                _ => (8, (14 - i) as usize),
            };
            if grid[r][c] {
                value |= 1 << i;
            }
        }
        let value = value ^ 0x5412;
        // The low 10 bits are the BCH remainder of the high 5: must be 0.
        let mut rem = value;
        for i in (10..=14).rev() {
            if rem & (1 << i) != 0 {
                rem ^= 0x537 << (i - 10);
            }
        }
        assert_eq!(rem, 0, "format info is not a valid BCH(15,5) code");
        // The high 5 bits are the error correction and the mask; the crate
        // stores the error correction inverted (`(ec ^ 1) << 3 | mask`).
        let simple = value >> 10;
        (((simple >> 3) ^ 1) as u8, (simple & 7) as u8)
    }

    /// Whether a module at (row, col) is inverted by `mask`.
    fn masked(mask: u8, r: usize, c: usize) -> bool {
        match mask {
            0 => (r + c).is_multiple_of(2),
            1 => r.is_multiple_of(2),
            2 => c.is_multiple_of(3),
            3 => (r + c).is_multiple_of(3),
            4 => (r / 2 + c / 3).is_multiple_of(2),
            5 => (r * c) % 2 + (r * c) % 3 == 0,
            6 => ((r * c) % 2 + (r * c) % 3).is_multiple_of(2),
            _ => ((r + c) % 2 + (r * c) % 3).is_multiple_of(2),
        }
    }

    /// Which modules are function patterns (never data) for a version 1 to 6
    /// code.
    fn functional(size: usize, version: usize) -> Vec<Vec<bool>> {
        let mut f = vec![vec![false; size]; size];
        for (r, row) in f.iter_mut().enumerate() {
            for (c, cell) in row.iter_mut().enumerate() {
                *cell = (r < 9 && c < 9)
                    || (r < 9 && c >= size - 8)
                    || (r >= size - 8 && c < 9)
                    || r == 6
                    || c == 6;
            }
        }
        // Alignment patterns: versions 2 to 6 have centers at 6 and size-7,
        // except where they would overlap a finder.
        if version >= 2 {
            for ci in [6, size - 7] {
                for cj in [6, size - 7] {
                    if (ci == 6 && cj == 6)
                        || (ci == 6 && cj == size - 7)
                        || (ci == size - 7 && cj == 6)
                    {
                        continue;
                    }
                    for row in f.iter_mut().take(ci + 3).skip(ci - 2) {
                        for cell in row.iter_mut().take(cj + 3).skip(cj - 2) {
                            *cell = true;
                        }
                    }
                }
            }
        }
        // The dark module.
        f[size - 8][8] = true;
        f
    }

    /// Decodes the module matrix of `code` back to its text: a small
    /// decoder for the alphanumeric mode of versions 1 to 6 at error
    /// correction M (emergency-sheet.md 10: the QR decodes back to the code).
    fn decode(code: &QrCode) -> String {
        let width = code.width();
        assert_eq!(width % 4, 1, "not a normal QR code");
        let version = (width - 17) / 4;
        assert!(
            (1..=6).contains(&version),
            "version {version} is out of range"
        );
        let colors = code.to_colors();
        let grid: Vec<Vec<bool>> = colors
            .chunks(width)
            .map(|row| row.iter().map(|c| *c == Color::Dark).collect())
            .collect();
        let (ec, mask) = format(&grid);
        // M, as the `qrcode` crate numbers it (L=0, M=1, Q=2, H=3).
        assert_eq!(ec, EcLevel::M as u8, "expected error correction M");

        // Read the data modules in the zigzag, skipping function patterns.
        let f = functional(width, version);
        let mut bits = Vec::new();
        let mut upward = true;
        let mut col = width as isize - 1;
        while col >= 0 {
            if col == 6 {
                col -= 1;
                continue;
            }
            let mut row = if upward { width as isize - 1 } else { 0 };
            let step = if upward { -1 } else { 1 };
            loop {
                if row >= 0 && (row as usize) < width {
                    for c in [col, col - 1] {
                        let (r, c) = (row as usize, c as usize);
                        if !f[r][c] {
                            bits.push(grid[r][c] != masked(mask, r, c));
                        }
                    }
                }
                row += step;
                if (upward && row < 0) || (!upward && row >= width as isize) {
                    break;
                }
            }
            upward = !upward;
            col -= 2;
        }
        let mut codewords = Vec::new();
        for chunk in bits.chunks(8) {
            let mut b = 0u8;
            for &bit in chunk {
                b = (b << 1) | bit as u8;
            }
            codewords.push(b);
        }
        assert!(codewords.len() >= TOTAL_CODEWORDS[version - 1]);
        codewords.truncate(TOTAL_CODEWORDS[version - 1]);

        // Undo the block interleaving: the interleaved stream holds the
        // i-th data codeword of every block before the (i+1)-th, so each
        // block is gathered at stride `block_count`.
        let (block_len, block_count) = BLOCKS_M[version - 1];
        let mut data = Vec::with_capacity(block_len * block_count);
        for b in 0..block_count {
            for j in 0..block_len {
                data.push(codewords[j * block_count + b]);
            }
        }

        // Parse the alphanumeric segment.
        let mut reader = BitReader::new(&data);
        assert_eq!(reader.take(4), 0b0010, "expected alphanumeric mode");
        let count = reader.take(9) as usize;
        let mut text = String::new();
        for _ in 0..count / 2 {
            let v = reader.take(11) as usize;
            text.push(ALPHANUM[v / 45] as char);
            text.push(ALPHANUM[v % 45] as char);
        }
        if count % 2 == 1 {
            let v = reader.take(6) as usize;
            text.push(ALPHANUM[v] as char);
        }
        text
    }

    /// Big-endian bit reader over codewords.
    struct BitReader<'a> {
        data: &'a [u8],
        pos: usize,
    }

    impl<'a> BitReader<'a> {
        fn new(data: &'a [u8]) -> Self {
            BitReader { data, pos: 0 }
        }
        fn take(&mut self, n: u32) -> u32 {
            let mut v = 0;
            for _ in 0..n {
                let byte = self.data[self.pos / 8];
                let bit = (byte >> (7 - self.pos % 8)) & 1;
                v = (v << 1) | bit as u32;
                self.pos += 1;
            }
            v
        }
    }

    #[test]
    fn qr_round_trips_the_module_matrix() {
        let code = sample_code();
        let qr = encode(&code).unwrap();
        assert_eq!(qr.error_correction_level(), EcLevel::M);
        // The decoder reads the matrix back to the printed text.
        assert_eq!(decode(&qr), code);
    }

    #[test]
    fn pdf_rects_draw_every_dark_module() {
        let code = sample_code();
        let qr = encode(&code).unwrap();
        let ops = pdf_rects(&qr, 0.0, 300.0, 3.0);
        let dark = qr.to_colors().iter().filter(|c| **c == Color::Dark).count();
        assert_eq!(ops.matches(" re f\n").count(), dark);
        // The quiet zone is not drawn: the code starts at the edge given.
        assert!(ops.starts_with("0 ") || ops.starts_with("0.0 "));
    }
}
