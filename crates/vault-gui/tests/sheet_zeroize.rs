//! The sheet buffer is zeroized on drop (emergency-sheet.md 4, 10). The lib
//! forbids unsafe code, so this test lives in its own crate: a recording
//! allocator snapshots every freed block, and the sheet's block must be all
//! zeros once the buffer is dropped.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::Mutex;

use vault_gui::sheet::{SheetBuffer, SheetPage};

/// Blocks freed at or above this size are snapshotted before being freed.
const MIN_SNAPSHOT: usize = 2048;

static SNAPSHOTS: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());

struct Recorder;

unsafe impl GlobalAlloc for Recorder {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the system allocator.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // `try_lock`: dealloc can re-enter while `SNAPSHOTS` is already
        // locked — clearing the snapshots vec or growing it on push frees
        // inner blocks through this hook, and the mutex is not reentrant.
        // Those freed blocks are bookkeeping, not sheet buffers, so skip
        // them; a locked `SNAPSHOTS` never means "this is a sheet buffer".
        if layout.size() >= MIN_SNAPSHOT
            && let Ok(mut snaps) = SNAPSHOTS.try_lock()
        {
            // SAFETY: `ptr` points at `layout.size()` live bytes: this
            // is the block being freed, before it is handed back.
            let bytes = unsafe { std::slice::from_raw_parts(ptr, layout.size()) }.to_vec();
            snaps.push(bytes);
        }
        // SAFETY: the system allocator.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOC: Recorder = Recorder;

/// A page with run-time-generated content: no literal code in the test.
fn sample_page() -> SheetPage {
    let mut page = SheetPage::new();
    page.date = "2026-01-01".to_owned();
    page.vault_name = "Test vault".to_owned();
    page.vault_short_id = "0123abcd".to_owned();
    const ALPHABET: &[u8] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
    let mut seed: u64 = 0xdead_beef_cafe_1234;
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
    page.code = groups.join("-");
    page
}

#[test]
fn sheet_buffer_is_zeroized_on_drop() {
    let page = sample_page();
    let buf = SheetBuffer::from_page(&page);
    let len = buf.len();
    assert!(len >= MIN_SNAPSHOT, "the sheet is too small to snapshot");
    // The bytes are really there before the drop.
    assert!(buf.as_slice().starts_with(b"%PDF-1.7\n"));
    assert!(buf.as_slice().iter().any(|&b| b != 0));
    SNAPSHOTS.lock().unwrap().clear();
    drop(buf);
    let zeroed = SNAPSHOTS
        .lock()
        .unwrap()
        .iter()
        .any(|b| b.len() == len && b.iter().all(|&x| x == 0));
    assert!(
        zeroed,
        "no all-zero block of length {len} was freed: the buffer was not zeroized on drop"
    );
}
