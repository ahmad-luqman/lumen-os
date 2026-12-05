//! Host integration test verifying `SnapEngine::take_snapshot` and
//! `SnapEngine::commit_layers` refuse cleanly with `SnapError::NoMem` under a
//! real refusing `GlobalAlloc` before publishing anything or corrupting reads
//! (#658).

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::UnsafeCell;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use lumen_bcache::{BlockDevice, BlockError, BlockInfo};
use lumen_snap::{BLOCK_SIZE, SECTORS_PER_BLOCK, SnapEngine, SnapError, format_store};

struct GuardedAlloc;

static REFUSE_ALLOC: AtomicBool = AtomicBool::new(false);
static REFUSED_COUNT: AtomicUsize = AtomicUsize::new(0);

// SAFETY: Delegates to `std::alloc::System` except while `REFUSE_ALLOC` is
// true, when allocations return null so fallible reservations return `Err`.
unsafe impl GlobalAlloc for GuardedAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if REFUSE_ALLOC.load(Ordering::Acquire) {
            REFUSED_COUNT.fetch_add(1, Ordering::AcqRel);
            return core::ptr::null_mut();
        }
        // SAFETY: Forwards caller's validated layout to `System`.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` came from `System::alloc` with `layout`.
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if REFUSE_ALLOC.load(Ordering::Acquire) {
            REFUSED_COUNT.fetch_add(1, Ordering::AcqRel);
            return core::ptr::null_mut();
        }
        // SAFETY: Forwards caller's validated arguments to `System`.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOC: GuardedAlloc = GuardedAlloc;

struct RefuseGuard;

impl RefuseGuard {
    fn enter() -> Self {
        REFUSED_COUNT.store(0, Ordering::SeqCst);
        REFUSE_ALLOC.store(true, Ordering::SeqCst);
        Self
    }
}

impl Drop for RefuseGuard {
    fn drop(&mut self) {
        REFUSE_ALLOC.store(false, Ordering::SeqCst);
    }
}

struct FixedDev {
    lock: AtomicBool,
    data: UnsafeCell<Vec<u8>>,
    writes: AtomicUsize,
    info: BlockInfo,
}

// SAFETY: `lock` serializes all access to `data`.
unsafe impl Sync for FixedDev {}

impl FixedDev {
    fn new(blocks: usize) -> Arc<Self> {
        Arc::new(Self {
            lock: AtomicBool::new(false),
            data: UnsafeCell::new(vec![0u8; blocks * BLOCK_SIZE]),
            writes: AtomicUsize::new(0),
            info: BlockInfo {
                sector_size: 512,
                sector_count: (blocks as u64) * SECTORS_PER_BLOCK,
                read_only: false,
                flush_supported: true,
            },
        })
    }

    fn with_data<R>(&self, f: impl FnOnce(&mut [u8]) -> R) -> R {
        while self.lock.swap(true, Ordering::Acquire) {
            core::hint::spin_loop();
        }
        // SAFETY: `self.lock` held exclusively.
        let res = f(unsafe { &mut *self.data.get() });
        self.lock.store(false, Ordering::Release);
        res
    }

    fn write_count(&self) -> usize {
        self.writes.load(Ordering::SeqCst)
    }
}

impl BlockDevice for FixedDev {
    fn info(&self) -> BlockInfo {
        self.info
    }

    fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), BlockError> {
        let off = (lba as usize) * 512;
        self.with_data(|data| buf.copy_from_slice(&data[off..off + buf.len()]));
        Ok(())
    }

    fn write_sectors(&self, lba: u64, buf: &[u8]) -> Result<(), BlockError> {
        let off = (lba as usize) * 512;
        self.writes.fetch_add(1, Ordering::SeqCst);
        self.with_data(|data| data[off..off + buf.len()].copy_from_slice(buf));
        Ok(())
    }

    fn flush(&self) -> Result<(), BlockError> {
        Ok(())
    }
}

#[test]
fn snapshot_and_commit_under_refusing_allocator_publish_nothing_and_preserve_reads() {
    let base = FixedDev::new(16);
    base.with_data(|data| {
        // Minimal ext4 superblock magic at offset 1024 + 0x38 for base marker writes.
        data[1024 + 0x38..1024 + 0x3a].copy_from_slice(&0xEF53u16.to_le_bytes());
    });
    let store = FixedDev::new(256);
    format_store(&*store, [0x42; 16], 16).expect("format store");

    let (mut eng, _) = SnapEngine::open_and_recover(Arc::clone(&base), Arc::clone(&store)).expect("open");
    eng.take_snapshot_with_base_marker("s1", 10).expect("s1");
    let blk1 = [0x11u8; BLOCK_SIZE];
    let blk2 = [0x22u8; BLOCK_SIZE];
    eng.write_sectors(SECTORS_PER_BLOCK, &blk1).expect("write blk 1");
    eng.take_snapshot_with_base_marker("s2", 20).expect("s2");
    eng.write_sectors(2 * SECTORS_PER_BLOCK, &blk2).expect("write blk 2");

    // Snapshot under real GlobalAlloc OOM: must fail with NoMem before any
    // store write, leaving layers and reads unchanged.
    let writes_before = store.write_count();
    let (snap_res, refused) = {
        let _g = RefuseGuard::enter();
        let r = eng.take_snapshot("s3", 30);
        (r, REFUSED_COUNT.load(Ordering::SeqCst))
    };
    assert_eq!(snap_res, Err(SnapError::NoMem));
    assert!(refused > 0, "expected real allocator refusal");
    assert_eq!(store.write_count(), writes_before, "nothing written on snapshot OOM");
    assert_eq!(eng.list_layers().len(), 2);

    let mut read1 = [0u8; BLOCK_SIZE];
    let mut read2 = [0u8; BLOCK_SIZE];
    eng.read_sectors(SECTORS_PER_BLOCK, &mut read1).expect("read blk 1");
    eng.read_sectors(2 * SECTORS_PER_BLOCK, &mut read2).expect("read blk 2");
    assert_eq!(read1, blk1);
    assert_eq!(read2, blk2);

    // Commit under real GlobalAlloc OOM: must fail with NoMem before publishing
    // `Committing`, leaving `!is_committing()` and reads unchanged.
    let writes_before = store.write_count();
    let (commit_res, refused) = {
        let _g = RefuseGuard::enter();
        let r = eng.commit_layers();
        (r, REFUSED_COUNT.load(Ordering::SeqCst))
    };
    assert_eq!(commit_res, Err(SnapError::NoMem));
    assert!(refused > 0, "expected real allocator refusal");
    assert_eq!(store.write_count(), writes_before, "nothing written on commit OOM");
    assert!(!eng.is_committing());
    eng.read_sectors(SECTORS_PER_BLOCK, &mut read1).expect("read blk 1");
    eng.read_sectors(2 * SECTORS_PER_BLOCK, &mut read2).expect("read blk 2");
    assert_eq!(read1, blk1);
    assert_eq!(read2, blk2);
}
