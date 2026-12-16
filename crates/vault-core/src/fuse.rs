//! A binary fuse filter (Graf and Lemire, 2022) with 8-bit fingerprints and
//! arity 3, used for the offline breach list (docs/design/vault-health.md 3.2).
//!
//! This file holds the file format, the builder (for the release job and
//! `tools/breach-filter`) and the reader. The reader never needs the whole
//! file in memory: it asks a [`ReadAt`] for 4 KiB blocks, always the three
//! blocks a lookup needs plus [`DECOYS`] random ones in shuffled order, so the
//! pattern of reads does not show which key was looked up.
//!
//! Keys are 64-bit; callers derive them from SHA-1 (see [`crate::breach`]).

use core::fmt;

use crate::rng::SecureRandom;

/// File magic.
pub const MAGIC: [u8; 8] = *b"SVFUSE\0\x01";
/// Header length; the fingerprints follow.
pub const HEADER_LEN: usize = 92;
/// Read granularity of lookups.
pub const BLOCK: u64 = 4096;
/// Random extra blocks read per lookup.
pub const DECOYS: usize = 3;

const ARITY: u32 = 3;
const MAX_SEGMENT: u32 = 1 << 18;
/// Peeling restarts with a new seed up to this many times.
const MAX_ATTEMPTS: u64 = 100;

/// Why a filter could not be read or built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FuseError {
    /// Shorter than the header.
    Truncated,
    /// Wrong magic (or an unknown version).
    BadMagic,
    /// Fingerprint bits or arity other than 8 and 3, or reserved bytes set.
    Unsupported,
    /// Header sizes are inconsistent or the file length does not match.
    BadSizes,
    /// Reading the file failed.
    Read,
    /// No seed worked (only for tiny or duplicated inputs).
    BuildFailed,
}

impl fmt::Display for FuseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            FuseError::Truncated => "the breach list is cut short",
            FuseError::BadMagic => "this is not a breach list this version understands",
            FuseError::Unsupported => "the breach list uses an unsupported layout",
            FuseError::BadSizes => "the breach list's sizes do not add up",
            FuseError::Read => "the breach list could not be read",
            FuseError::BuildFailed => "the filter could not be built",
        })
    }
}

impl std::error::Error for FuseError {}

/// Random-access reads, so a lookup never needs the 1 GB file in memory.
pub trait ReadAt {
    /// Fill `buf` from `offset`; reads past the end are an error.
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> Result<(), FuseError>;
}

impl ReadAt for [u8] {
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> Result<(), FuseError> {
        let start = usize::try_from(offset).map_err(|_| FuseError::Read)?;
        let end = start.checked_add(buf.len()).ok_or(FuseError::Read)?;
        buf.copy_from_slice(self.get(start..end).ok_or(FuseError::Read)?);
        Ok(())
    }
}

impl ReadAt for Vec<u8> {
    fn read_exact_at(&self, buf: &mut [u8], offset: u64) -> Result<(), FuseError> {
        self.as_slice().read_exact_at(buf, offset)
    }
}

/// The fixed header fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Header {
    /// Hash seed.
    pub seed: u64,
    /// Segment length (a power of two).
    pub segment_length: u32,
    /// `segment_length - 1`.
    pub segment_length_mask: u32,
    /// Number of segments.
    pub segment_count: u32,
    /// `segment_count * segment_length`.
    pub segment_count_length: u32,
    /// Fingerprint array length in bytes.
    pub array_length: u64,
    /// Keys in the filter.
    pub entries: u64,
    /// Unix seconds of the source download.
    pub source_date: u64,
    /// SHA-256 of the sorted, deduplicated source key list.
    pub source_hash: [u8; 32],
}

fn u32_at(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes(b[o..o + 4].try_into().expect("4 bytes"))
}
fn u64_at(b: &[u8], o: usize) -> u64 {
    u64::from_le_bytes(b[o..o + 8].try_into().expect("8 bytes"))
}

impl Header {
    /// Parse and bounds-check a header. `file_len` is the whole file's length,
    /// which must equal the header plus `array_length`.
    pub fn parse(b: &[u8], file_len: u64) -> Result<Header, FuseError> {
        if b.len() < HEADER_LEN {
            return Err(FuseError::Truncated);
        }
        if b[..8] != MAGIC {
            return Err(FuseError::BadMagic);
        }
        if b[8] != 8 || u32::from(b[9]) != ARITY || b[10] != 0 || b[11] != 0 {
            return Err(FuseError::Unsupported);
        }
        let h = Header {
            seed: u64_at(b, 12),
            segment_length: u32_at(b, 20),
            segment_length_mask: u32_at(b, 24),
            segment_count: u32_at(b, 28),
            segment_count_length: u32_at(b, 32),
            array_length: u64_at(b, 36),
            entries: u64_at(b, 44),
            source_date: u64_at(b, 52),
            source_hash: b[60..92].try_into().expect("32 bytes"),
        };
        let sl = u64::from(h.segment_length);
        let ok = h.segment_length.is_power_of_two()
            && h.segment_length <= MAX_SEGMENT
            && h.segment_length_mask == h.segment_length - 1
            && h.segment_count >= 1
            && u64::from(h.segment_count) * sl == u64::from(h.segment_count_length)
            && h.array_length == (u64::from(h.segment_count) + u64::from(ARITY) - 1) * sl
            && file_len == HEADER_LEN as u64 + h.array_length;
        if ok { Ok(h) } else { Err(FuseError::BadSizes) }
    }

    /// The three positions and the fingerprint of an already mixed key.
    fn slots(&self, hash: u64) -> ([u64; 3], u8) {
        let h0 = ((u128::from(hash) * u128::from(self.segment_count_length)) >> 64) as u32;
        let h1 = h0 + self.segment_length;
        let h2 = h1 + self.segment_length;
        let h1 = h1 ^ (((hash >> 18) as u32) & self.segment_length_mask);
        let h2 = h2 ^ ((hash as u32) & self.segment_length_mask);
        (
            [u64::from(h0), u64::from(h1), u64::from(h2)],
            fingerprint(hash),
        )
    }
}

fn fingerprint(hash: u64) -> u8 {
    (hash ^ (hash >> 32)) as u8
}

/// MurmurHash3's 64-bit finalizer.
fn murmur64(mut h: u64) -> u64 {
    h ^= h >> 33;
    h = h.wrapping_mul(0xff51_afd7_ed55_8ccd);
    h ^= h >> 33;
    h = h.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    h ^ (h >> 33)
}

fn mix(key: u64, seed: u64) -> u64 {
    murmur64(key.wrapping_add(seed))
}

/// An open filter file.
pub struct Filter<R: ReadAt> {
    src: R,
    header: Header,
    len: u64,
}

impl<R: ReadAt> Filter<R> {
    /// Open a filter of `len` bytes, checking the header against the length
    /// before anything else is read.
    pub fn open(src: R, len: u64) -> Result<Filter<R>, FuseError> {
        let mut head = [0u8; HEADER_LEN];
        if len < HEADER_LEN as u64 {
            return Err(FuseError::Truncated);
        }
        src.read_exact_at(&mut head, 0)?;
        let header = Header::parse(&head, len)?;
        Ok(Filter { src, header, len })
    }

    /// The parsed header.
    pub fn header(&self) -> &Header {
        &self.header
    }

    /// Whether `key` is probably in the set: always true for members, true for
    /// about 1 in 256 others. Reads whole blocks (the three that matter plus
    /// [`DECOYS`] random ones, shuffled) so the access pattern hides the key.
    pub fn contains(&self, key: u64, rng: &mut dyn SecureRandom) -> Result<bool, FuseError> {
        let (pos, fp) = self.header.slots(mix(key, self.header.seed));
        let blocks = self.len.div_ceil(BLOCK);
        let mut wanted: Vec<(u64, Option<u64>)> = pos
            .iter()
            .map(|p| ((HEADER_LEN as u64 + p) / BLOCK, Some(HEADER_LEN as u64 + p)))
            .collect();
        let mut rnd = [0u8; 8 * (DECOYS + 8)];
        rng.fill(&mut rnd).map_err(|_| FuseError::Read)?;
        let mut r = rnd
            .as_chunks::<8>()
            .0
            .iter()
            .map(|c| u64::from_le_bytes(*c));
        for _ in 0..DECOYS {
            wanted.push((r.next().expect("filled") % blocks, None));
        }
        // Fisher-Yates.
        for i in (1..wanted.len()).rev() {
            let j = (r.next().expect("filled") % (i as u64 + 1)) as usize;
            wanted.swap(i, j);
        }
        let mut acc = 0u8;
        let mut buf = vec![0u8; BLOCK as usize];
        for (blk, at) in wanted {
            let start = blk * BLOCK;
            let n = usize::try_from((self.len - start).min(BLOCK)).map_err(|_| FuseError::Read)?;
            self.src.read_exact_at(&mut buf[..n], start)?;
            if let Some(abs) = at {
                acc ^= buf[(abs - start) as usize];
            }
        }
        Ok(acc == fp)
    }
}

/// Build a filter over `keys` (any order, duplicates allowed). Deterministic:
/// the same key set, `source_date` gives the same bytes. The seed search
/// starts from the SHA-256 of the sorted key list.
pub fn build(keys: &[u64], source_date: u64) -> Result<Vec<u8>, FuseError> {
    build_vec(keys.to_vec(), source_date)
}

/// Like [`build`], but sorts and deduplicates `keys` in place, so a build over
/// a billion keys holds one copy of them, not two.
///
/// Memory, for `n` keys: the keys (8 bytes each), plus while peeling 5 bytes
/// for each of the about 1.13 n slots (a count and the index of the key last
/// seen there), plus the output (1.13 n bytes) after the counts are freed: about
/// 13 bytes a key (measured: 3.9 GiB for 300 million keys), 13 GiB for the 1
/// billion of Pwned Passwords. No per-key
/// stack or hash list is kept.
pub fn build_vec(mut keys: Vec<u64>, source_date: u64) -> Result<Vec<u8>, FuseError> {
    use sha2::{Digest, Sha256};
    keys.sort_unstable();
    keys.dedup();
    let n = keys.len();
    let mut sh = Sha256::new();
    for k in &keys {
        sh.update(k.to_le_bytes());
    }
    let source_hash: [u8; 32] = sh.finalize().into();

    let segment_length = if n == 0 {
        4
    } else {
        let l = ((n as f64).ln() / 3.33_f64.ln() + 2.25).floor();
        (1u32 << (l.max(2.0) as u32).min(18)).min(MAX_SEGMENT)
    };
    let size_factor = if n <= 1 {
        1.125
    } else {
        (0.875 + 0.25 * 1e6_f64.ln() / (n as f64).ln()).max(1.125)
    };
    let capacity = if n > 1 {
        (n as f64 * size_factor).round() as u64
    } else {
        0
    };
    let sl = u64::from(segment_length);
    let init = (capacity.div_ceil(sl)).saturating_sub(u64::from(ARITY) - 1);
    let array_len0 = (init + u64::from(ARITY) - 1) * sl;
    let mut segment_count = array_len0.div_ceil(sl);
    segment_count = if segment_count < u64::from(ARITY) {
        1
    } else {
        segment_count - (u64::from(ARITY) - 1)
    };
    let array_length = (segment_count + u64::from(ARITY) - 1) * sl;
    let segment_count_length = segment_count * sl;
    let mut header = Header {
        seed: u64::from_le_bytes(source_hash[..8].try_into().expect("8")),
        segment_length,
        segment_length_mask: segment_length - 1,
        segment_count: u32::try_from(segment_count).map_err(|_| FuseError::BuildFailed)?,
        segment_count_length: u32::try_from(segment_count_length)
            .map_err(|_| FuseError::BuildFailed)?,
        array_length,
        entries: n as u64,
        source_date,
        source_hash,
    };
    let len = usize::try_from(array_length).map_err(|_| FuseError::BuildFailed)?;
    let seed0 = header.seed;
    for attempt in 0..MAX_ATTEMPTS {
        header.seed = seed0.wrapping_add(attempt.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        if let Some(fps) = try_build(&keys, &header, len) {
            let mut out = Vec::with_capacity(HEADER_LEN + len);
            out.extend_from_slice(&MAGIC);
            out.extend_from_slice(&[8, ARITY as u8, 0, 0]);
            out.extend_from_slice(&header.seed.to_le_bytes());
            out.extend_from_slice(&header.segment_length.to_le_bytes());
            out.extend_from_slice(&header.segment_length_mask.to_le_bytes());
            out.extend_from_slice(&header.segment_count.to_le_bytes());
            out.extend_from_slice(&header.segment_count_length.to_le_bytes());
            out.extend_from_slice(&header.array_length.to_le_bytes());
            out.extend_from_slice(&header.entries.to_le_bytes());
            out.extend_from_slice(&header.source_date.to_le_bytes());
            out.extend_from_slice(&header.source_hash);
            debug_assert_eq!(out.len(), HEADER_LEN);
            out.extend_from_slice(&fps);
            return Ok(out);
        }
    }
    Err(FuseError::BuildFailed)
}

/// One peeling attempt; `None` if the hypergraph has a cycle.
///
/// Each slot holds a small count and the XOR of the (1-based) indexes of the
/// keys in it. A slot with count 1 therefore names its only key, which is
/// peeled: removed from its other two slots. A peeled slot keeps that key's
/// index, so afterwards `xor` maps every matched slot to its key and no list
/// of peeled keys is needed. Slots are swept in order and a short stack
/// follows each cascade, so the order is the same on every run.
fn try_build(keys: &[u64], h: &Header, len: usize) -> Option<Vec<u8>> {
    if len > u32::MAX as usize || keys.len() >= u32::MAX as usize {
        return None;
    }
    let mut count = vec![0u8; len];
    let mut xor = vec![0u32; len];
    for (i, &k) in keys.iter().enumerate() {
        let hash = mix(k, h.seed);
        for p in h.slots(hash).0 {
            let p = p as usize;
            count[p] = count[p].checked_add(1)?;
            xor[p] ^= i as u32 + 1;
        }
    }
    let mut peeled = 0usize;
    let mut stack: Vec<u32> = Vec::new();
    for start in 0..len {
        if count[start] != 1 {
            continue;
        }
        stack.push(start as u32);
        while let Some(i) = stack.pop() {
            let i = i as usize;
            if count[i] != 1 {
                continue;
            }
            let id = xor[i];
            let hash = mix(keys[id as usize - 1], h.seed);
            peeled += 1;
            for p in h.slots(hash).0 {
                let j = p as usize;
                count[j] -= 1;
                if j != i {
                    xor[j] ^= id;
                    if count[j] == 1 {
                        stack.push(j as u32);
                    }
                }
            }
        }
    }
    drop(count);
    if peeled != keys.len() {
        return None;
    }
    // Fingerprints. A matched slot's value depends on the other two slots of
    // its key, when those are matched too (an unmatched slot stays 0); the
    // peeling order makes that dependency acyclic, so a depth-first walk with
    // a "done" bit per slot fills them all.
    let mut fps = vec![0u8; len];
    let mut done = vec![0u8; len.div_ceil(8)];
    let is_done = |d: &[u8], i: usize| d[i / 8] >> (i % 8) & 1 == 1;
    for first in 0..len {
        if xor[first] == 0 || is_done(&done, first) {
            continue;
        }
        stack.push(first as u32);
        while let Some(&top) = stack.last() {
            let i = top as usize;
            if is_done(&done, i) {
                stack.pop();
                continue;
            }
            let (pos, fp) = h.slots(mix(keys[xor[i] as usize - 1], h.seed));
            let mut v = fp;
            let mut waiting = false;
            for p in pos {
                let j = p as usize;
                if j == i {
                    continue;
                }
                if xor[j] != 0 && !is_done(&done, j) {
                    stack.push(j as u32);
                    waiting = true;
                } else {
                    v ^= fps[j];
                }
            }
            if !waiting {
                fps[i] = v;
                done[i / 8] |= 1 << (i % 8);
                stack.pop();
            }
        }
    }
    Some(fps)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rng::OsRandom;

    /// A different 64-bit value on every call and every run (process id,
    /// clock and a counter), so no test value is a constant.
    fn fresh() -> u64 {
        use std::sync::atomic::{AtomicU64, Ordering};
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos() as u64);
        murmur64(
            nanos ^ (u64::from(std::process::id()) << 32) ^ NEXT.fetch_add(1, Ordering::Relaxed),
        )
    }

    /// `n` distinct pseudo-random keys, different on every call and run.
    fn keys(n: u64) -> Vec<u64> {
        let base = fresh();
        (0..n)
            .map(|i| murmur64(i.wrapping_mul(2).wrapping_add(base)))
            .collect()
    }

    #[test]
    fn members_found_and_false_positives_near_theory() {
        let k = keys(50_000);
        let bytes = build(&k, 1_700_000_000).unwrap();
        let f = Filter::open(bytes.clone(), bytes.len() as u64).unwrap();
        assert_eq!(f.header().entries, 50_000);
        let mut rng = OsRandom;
        for &x in k.iter().step_by(97) {
            assert!(f.contains(x, &mut rng).unwrap());
        }
        let others = keys(100_000);
        let k_set: std::collections::HashSet<u64> = k.iter().copied().collect();
        let mut hits = 0;
        let mut total = 0;
        for &x in others.iter().filter(|x| !k_set.contains(x)) {
            total += 1;
            if f.contains(x, &mut rng).unwrap() {
                hits += 1;
            }
        }
        let rate = f64::from(hits) / f64::from(total);
        assert!((rate - 1.0 / 256.0).abs() < 0.0015, "rate {rate}");
    }

    #[test]
    fn build_is_deterministic_and_order_independent() {
        let mut k = keys(2_000);
        let a = build(&k, 5).unwrap();
        k.reverse();
        k.push(k[0]); // a duplicate changes nothing
        assert_eq!(a, build(&k, 5).unwrap());
        assert_ne!(a, build(&k, 6).unwrap());
    }

    #[test]
    fn tiny_and_empty_sets() {
        for n in [0u64, 1, 2, 5, 40] {
            let k = keys(n);
            let b = build(&k, 0).unwrap();
            let f = Filter::open(b.clone(), b.len() as u64).unwrap();
            for &x in &k {
                assert!(f.contains(x, &mut OsRandom).unwrap(), "n={n}");
            }
        }
    }

    #[test]
    fn bad_headers_are_refused() {
        let b = build(&keys(500), 0).unwrap();
        let len = b.len() as u64;
        assert!(Filter::open(b[..50].to_vec(), 50).is_err());
        assert!(Filter::open(b[..b.len() - 1].to_vec(), len - 1).is_err());
        assert!(Filter::open(b.clone(), len + 1).is_err());
        for (at, val) in [
            (0usize, 0xffu8),
            (7, 2),
            (8, 16),
            (9, 4),
            (10, 1),
            (24, 1),
            (31, 9),
        ] {
            let mut c = b.clone();
            c[at] ^= val;
            assert!(Filter::open(c, len).is_err(), "byte {at}");
        }
    }

    #[test]
    fn lookup_reads_whole_blocks_with_decoys() {
        use std::cell::RefCell;
        struct Spy(Vec<u8>, RefCell<Vec<(u64, usize)>>);
        impl ReadAt for Spy {
            fn read_exact_at(&self, buf: &mut [u8], off: u64) -> Result<(), FuseError> {
                if off != 0 || buf.len() != HEADER_LEN {
                    self.1.borrow_mut().push((off, buf.len()));
                }
                self.0.read_exact_at(buf, off)
            }
        }
        let b = build(&keys(20_000), 0).unwrap();
        let len = b.len() as u64;
        let f = Filter::open(Spy(b, RefCell::default()), len).unwrap();
        f.contains(42, &mut OsRandom).unwrap();
        let log = f.src.1.borrow();
        assert_eq!(log.len(), 3 + DECOYS);
        assert!(
            log.iter()
                .all(|(o, n)| o % BLOCK == 0 && (*n as u64 == BLOCK || o + *n as u64 == len))
        );
    }
}
