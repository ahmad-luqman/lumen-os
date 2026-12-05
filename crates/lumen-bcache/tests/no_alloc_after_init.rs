//! Host test verifying `BlockCache` performs zero heap allocations on lookups,
//! inserts, evictions, `invalidate_all`, and `resume_writeback` once built (#658).

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::UnsafeCell;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use lumen_bcache::{BLOCK_SIZE, BlockCache, BlockDevice, BlockError, BlockInfo};

struct GuardedAlloc;

static REFUSE_ALLOC: AtomicBool = AtomicBool::new(false);
static REFUSED_COUNT: AtomicUsize = AtomicUsize::new(0);

// SAFETY: Delegates directly to `std::alloc::System` except while
// `REFUSE_ALLOC` is set, in which case `alloc`/`realloc` return null (causing
// infallible allocations to abort and fallible `try_reserve` to fail).
unsafe impl GlobalAlloc for GuardedAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if REFUSE_ALLOC.load(Ordering::Acquire) {
            REFUSED_COUNT.fetch_add(1, Ordering::AcqRel);
            return core::ptr::null_mut();
        }
        // SAFETY: Forwards the caller's validated `layout` to the system allocator.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: `ptr` was allocated by `System` with `layout` (null allocations never reach `dealloc`).
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if REFUSE_ALLOC.load(Ordering::Acquire) {
            REFUSED_COUNT.fetch_add(1, Ordering::AcqRel);
            return core::ptr::null_mut();
        }
        // SAFETY: Forwards the caller's validated `ptr`, `layout`, and `new_size` to `System`.
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static ALLOC: GuardedAlloc = GuardedAlloc;

struct NoAllocGuard;

impl NoAllocGuard {
    fn enter() -> Self {
        REFUSED_COUNT.store(0, Ordering::SeqCst);
        REFUSE_ALLOC.store(true, Ordering::SeqCst);
        Self
    }
}

impl Drop for NoAllocGuard {
    fn drop(&mut self) {
        REFUSE_ALLOC.store(false, Ordering::SeqCst);
    }
}

struct FixedMemDev {
    lock: AtomicBool,
    data: UnsafeCell<Vec<u8>>,
    info: BlockInfo,
}

// SAFETY: `lock` serializes all access to `data`.
unsafe impl Sync for FixedMemDev {}

impl FixedMemDev {
    fn new(blocks: usize) -> Self {
        let mut data = vec![0u8; blocks * BLOCK_SIZE];
        for blk in 0..blocks {
            let off = blk * BLOCK_SIZE;
            data[off..off + 8].copy_from_slice(&(blk as u64).to_le_bytes());
            data[off + BLOCK_SIZE - 8..off + BLOCK_SIZE].copy_from_slice(&((blk as u64) ^ 0xa5a5).to_le_bytes());
        }
        Self {
            lock: AtomicBool::new(false),
            data: UnsafeCell::new(data),
            info: BlockInfo {
                sector_size: 512,
                sector_count: (blocks * (BLOCK_SIZE / 512)) as u64,
                read_only: false,
                flush_supported: true,
            },
        }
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
}

impl BlockDevice for FixedMemDev {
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
        self.with_data(|data| data[off..off + buf.len()].copy_from_slice(buf));
        Ok(())
    }

    fn flush(&self) -> Result<(), BlockError> {
        Ok(())
    }
}

#[test]
fn block_cache_inserts_evicts_and_invalidates_without_allocating() {
    // 1. Cold cache (only slot 0 pre-allocated): under a refusing allocator,
    //    reads, writes, evictions, and invalidate_all all succeed via slot 0
    //    without panicking (`try_alloc_buf` falls back cleanly to LRU eviction).
    {
        let cache = BlockCache::new(FixedMemDev::new(32), 8).unwrap();
        let mut buf = [0u8; 8];
        let mut mismatch = None;
        let refused = {
            let _guard = NoAllocGuard::enter();
            for blk in 0..24u64 {
                if cache.read_at(blk * BLOCK_SIZE as u64, &mut buf).is_err() || u64::from_le_bytes(buf) != blk {
                    mismatch = Some(("cold_fwd", blk, u64::from_le_bytes(buf)));
                    break;
                }
            }
            if mismatch.is_none() && cache.invalidate_all().is_err() {
                mismatch = Some(("cold_inv", 0, 0));
            }
            if mismatch.is_none() {
                for blk in (0..24u64).rev() {
                    if cache.read_at(blk * BLOCK_SIZE as u64, &mut buf).is_err() || u64::from_le_bytes(buf) != blk {
                        mismatch = Some(("cold_rev", blk, u64::from_le_bytes(buf)));
                        break;
                    }
                }
            }
            REFUSED_COUNT.load(Ordering::SeqCst)
        };
        assert_eq!(mismatch, None);
        assert!(refused > 0, "lazy slot growth hit refusing allocator and fell back");
    }

    // 2. Warmed cache across full capacity (1, 2, 8, 16 slots): after
    //    invalidate_all, inserting, probing, updating, and evicting 4x capacity
    //    performs literally ZERO heap allocation attempts (SlotIndex open
    //    addressing + backward-shift deletion + pre-allocated slots).
    for cap in [1usize, 2, 8, 16] {
        let total_blocks = cap * 4;
        let cache = BlockCache::new(FixedMemDev::new(total_blocks), cap).unwrap();
        let mut buf = [0u8; 8];
        // Warm every slot before entering the no-allocation window.
        for blk in 0..cap as u64 {
            cache.read_at(blk * BLOCK_SIZE as u64, &mut buf).unwrap();
            assert_eq!(u64::from_le_bytes(buf), blk);
        }
        assert_eq!(cache.stats().cached, cap);

        let mut mismatch = None;
        let refused = {
            let _guard = NoAllocGuard::enter();
            if cache.invalidate_all().is_err() || cache.stats().cached != 0 {
                mismatch = Some(("warm_inv", 0, 0));
            }

            // Walk 4x capacity forward and backward (triggers repeated inserts,
            // hash collisions, backward-shift removals, and dirty writebacks).
            'passes: for pass in 0..3u64 {
                if mismatch.is_some() {
                    break;
                }
                for blk in 0..total_blocks as u64 {
                    if cache.read_at(blk * BLOCK_SIZE as u64, &mut buf).is_err() {
                        mismatch = Some(("read", blk, pass));
                        break 'passes;
                    }
                    let expect = if pass == 0 { blk } else { blk ^ ((pass - 1) << 32) };
                    if u64::from_le_bytes(buf) != expect {
                        mismatch = Some(("data", blk, u64::from_le_bytes(buf)));
                        break 'passes;
                    }
                    let next_val = blk ^ (pass << 32);
                    if cache.write_at(blk * BLOCK_SIZE as u64, &next_val.to_le_bytes()).is_err() {
                        mismatch = Some(("write", blk, pass));
                        break 'passes;
                    }
                }
            }
            if mismatch.is_none() {
                for blk in (0..total_blocks as u64).rev() {
                    if cache.read_at(blk * BLOCK_SIZE as u64, &mut buf).is_err()
                        || u64::from_le_bytes(buf) != (blk ^ (2u64 << 32))
                    {
                        mismatch = Some(("verify", blk, u64::from_le_bytes(buf)));
                        break;
                    }
                }
            }
            if mismatch.is_none() && (cache.invalidate_all().is_err() || cache.resume_writeback().is_err()) {
                mismatch = Some(("end_inv", 0, 0));
            }
            REFUSED_COUNT.load(Ordering::SeqCst)
        };
        assert_eq!(mismatch, None, "cap={cap}");
        assert_eq!(refused, 0, "cap={cap} attempted an allocation");
    }

    // 3. Double `invalidate_all` on a partly filled cache under the refusing
    //    allocator must not duplicate free-slot indices or overflow `free_slots`
    //    (kills dropping `free_slots.clear()` in `invalidate_all`).
    {
        let cap = 8usize;
        let cache = BlockCache::new(FixedMemDev::new(cap * 2), cap).unwrap();
        let mut buf = [0u8; 8];
        // Warm all `cap` slots so `allocated_slots == cap`.
        for blk in 0..cap as u64 {
            cache.read_at(blk * BLOCK_SIZE as u64, &mut buf).unwrap();
            assert_eq!(u64::from_le_bytes(buf), blk);
        }
        let mut mismatch = None;
        let refused = {
            let _guard = NoAllocGuard::enter();
            // First invalidate leaves `free_slots` full (`cap` entries); load
            // only 3 blocks (partly filled), then invalidate a SECOND time.
            if cache.invalidate_all().is_err() {
                mismatch = Some(("inv1", 0, 0));
            }
            for blk in 0..3u64 {
                if mismatch.is_none()
                    && (cache.read_at(blk * BLOCK_SIZE as u64, &mut buf).is_err() || u64::from_le_bytes(buf) != blk)
                {
                    mismatch = Some(("partial", blk, u64::from_le_bytes(buf)));
                }
            }
            if mismatch.is_none() && cache.invalidate_all().is_err() {
                mismatch = Some(("inv2", 0, 0));
            }
            // Now fill all `cap` slots with distinct blocks and read them back
            // (all must stay resident with their own bytes — duplicate free-slot
            // indices would cause two blocks to alias one slot).
            for blk in 0..cap as u64 {
                if mismatch.is_none()
                    && (cache.read_at(blk * BLOCK_SIZE as u64, &mut buf).is_err() || u64::from_le_bytes(buf) != blk)
                {
                    mismatch = Some(("fill", blk, u64::from_le_bytes(buf)));
                }
            }
            for blk in 0..cap as u64 {
                if mismatch.is_none()
                    && (cache.read_at(blk * BLOCK_SIZE as u64, &mut buf).is_err() || u64::from_le_bytes(buf) != blk)
                {
                    mismatch = Some(("verify", blk, u64::from_le_bytes(buf)));
                }
            }
            REFUSED_COUNT.load(Ordering::SeqCst)
        };
        assert_eq!(mismatch, None);
        assert_eq!(refused, 0, "double invalidate_all must not reallocate");
    }
}
