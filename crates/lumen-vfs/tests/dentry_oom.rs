//! Dentry queue growth is optional even when a successful lookup cannot cache it.

use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

use lumen_vfs::{DentryCache, DentryTarget, DevId};

static REFUSE_FROM: AtomicUsize = AtomicUsize::new(usize::MAX);
static REFUSED: AtomicUsize = AtomicUsize::new(0);

struct Refusing;

// SAFETY: Allowed allocations and all frees delegate to System; allocation
// failure returns null as permitted by GlobalAlloc.
unsafe impl GlobalAlloc for Refusing {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.size() >= REFUSE_FROM.load(Ordering::SeqCst) {
            REFUSED.store(layout.size(), Ordering::SeqCst);
            return std::ptr::null_mut();
        }
        // SAFETY: The caller supplies a valid allocation layout.
        unsafe { System.alloc(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: The caller supplies the live allocation and its original layout.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: Refusing = Refusing;

struct Refusal;

impl Drop for Refusal {
    fn drop(&mut self) {
        REFUSE_FROM.store(usize::MAX, Ordering::SeqCst);
    }
}

#[test]
fn dentry_queue_growth_failure_skips_cache_and_recovers() {
    let mut cache = DentryCache::new(1024);
    let target = DentryTarget { dev: DevId::ROOT, ino: 2 };
    for parent in 0..512 {
        cache.insert(DevId::ROOT, parent, b"child", target);
    }
    let generation = cache.invalidation_gen();
    REFUSE_FROM.store(32 * 1024, Ordering::SeqCst);
    let refusal = Refusal;
    // The 513th queue record forces the same 40 KiB allocation refused by
    // streaming_exec's 32 KiB seam, independently of preceding kernel tests.
    let matched = cache.insert_if_gen(DevId::ROOT, 512, b"child", target, generation);
    drop(refusal);
    assert_eq!(REFUSED.load(Ordering::SeqCst), 40960);
    assert!(matched, "allocation failure is not a namespace-generation race");
    assert_eq!(cache.invalidation_gen(), generation);
    assert_eq!(cache.len(), 512);
    assert_eq!(cache.get(DevId::ROOT, 512, b"child"), None);
    for parent in 0..512 {
        assert_eq!(cache.get(DevId::ROOT, parent, b"child"), Some(target));
    }

    // A later lookup can cache the skipped entry; FIFO eviction and namespace
    // invalidation must still work after the failed growth.
    for parent in 512..1025 {
        assert!(cache.insert_if_gen(DevId::ROOT, parent, b"child", target, generation));
    }
    assert_eq!(cache.len(), 1024);
    assert_eq!(cache.get(DevId::ROOT, 0, b"child"), None);
    assert_eq!(cache.get(DevId::ROOT, 1, b"child"), Some(target));
    assert_eq!(cache.get(DevId::ROOT, 512, b"child"), Some(target));
    cache.invalidate(DevId::ROOT, 512, b"child");
    assert!(!cache.insert_if_gen(DevId::ROOT, 512, b"child", target, generation));
    assert_eq!(cache.get(DevId::ROOT, 512, b"child"), None);
}
