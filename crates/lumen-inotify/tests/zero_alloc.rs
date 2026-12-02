//! Single-test counting allocator proof; event-name deallocation is allowed.
use lumen_inotify::*;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

struct Counting;

static FAIL: AtomicBool = AtomicBool::new(false);
static ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);
static DEALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);

// SAFETY: Calls delegate to System or return null to signal allocation failure.
// Realloc failure leaves the original allocation intact; atomics track calls.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::SeqCst);
        if FAIL.load(Ordering::SeqCst) {
            return std::ptr::null_mut();
        }
        // SAFETY: Caller upholds `GlobalAlloc::alloc` preconditions.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::SeqCst);
        if FAIL.load(Ordering::SeqCst) {
            return std::ptr::null_mut();
        }
        // SAFETY: Caller upholds `GlobalAlloc::alloc_zeroed` preconditions.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::SeqCst);
        if FAIL.load(Ordering::SeqCst) {
            return std::ptr::null_mut();
        }
        // SAFETY: Caller upholds `GlobalAlloc::realloc` preconditions.
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        DEALLOC_COUNT.fetch_add(1, Ordering::SeqCst);
        // SAFETY: Caller upholds `GlobalAlloc::dealloc` preconditions.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static A: Counting = Counting;

fn no_alloc<R>(f: impl FnOnce() -> R) -> R {
    let before = ALLOC_COUNT.load(Ordering::SeqCst);
    let result = f();
    assert_eq!(ALLOC_COUNT.load(Ordering::SeqCst), before);
    result
}
fn fail_alloc<R>(f: impl FnOnce() -> R) -> R {
    FAIL.store(true, Ordering::SeqCst);
    let result = f();
    FAIL.store(false, Ordering::SeqCst);
    result
}
#[test]
fn allocation_contract_and_failures() {
    let before = ALLOC_COUNT.load(Ordering::SeqCst);
    drop(std::hint::black_box(Box::new([0u8; 32])));
    assert!(ALLOC_COUNT.load(Ordering::SeqCst) > before);
    let u = User::new(Limits { max_user_instances: 8, max_user_watches: 8, max_queued_events: 1 });
    let mut i = u.create().unwrap();
    let usage = u.usage();
    assert_eq!(fail_alloc(|| i.add_watch(1, IN_OPEN)), Err(Errno::NoMem));
    assert_eq!(u.usage(), usage);
    assert_eq!(i.wd_of(&1), None);
    let wd = i.add_watch(1, IN_OPEN).unwrap();
    i.deliver(Event::new(wd, IN_OPEN, 0, b"name").unwrap());
    let full_event = Event::new(wd, IN_OPEN, 0, b"dropped").unwrap();
    no_alloc(|| {
        assert!(i.readable());
        assert_eq!(i.fionread(), 32);
        assert_eq!(i.deliver(full_event).delivery, Delivery::Overflow);
        assert_eq!(i.queue_overflow(), Delivery::Overflow);
        assert_eq!(i.fionread(), 48);
        assert_eq!(i.peek_len(), Some(32));
        assert_eq!(i.read_one(&mut [0; 15]), Err(Errno::Inval));
        assert_eq!(i.read_one(&mut [0; 32]), Ok(32));
        assert_eq!(i.peek_len(), Some(16));
        assert_eq!(i.read_one(&mut [0; 16]), Ok(16));
        assert!(!i.readable());
        assert_eq!(i.fionread(), 0);
        assert_eq!(i.read(&mut []), Err(Errno::WouldBlock));
        assert_eq!(i.read_one(&mut []), Err(Errno::WouldBlock));
    });
    drop(i);
    assert_eq!(fail_alloc(|| u.create::<u32>()).unwrap_err(), Errno::NoMem);
    assert_eq!(u.usage(), (0, 0));
    let mut i = u.create().unwrap();
    let wd = i.add_watch(1, IN_OPEN).unwrap();
    // create reserves exactly one slot; the marker makes capacity equal len.
    i.queue_overflow();
    let bytes = i.fionread();
    let event = Event::new(wd, IN_OPEN, 0, b"").unwrap();
    let result = fail_alloc(|| i.deliver(event));
    assert_eq!(result.delivery, Delivery::Overflow);
    assert_eq!(i.fionread(), bytes);
    drop(i);
    let mut i = u.create().unwrap();
    let wd = i.add_watch(1, IN_OPEN | IN_ONESHOT).unwrap();
    assert_eq!(fail_alloc(|| Event::new(wd, IN_OPEN, 0, b"name")), Err(Errno::NoMem));
    no_alloc(|| {
        i.queue_overflow();
    });
    assert_eq!(i.wd_of(&1), Some(wd));
    i.read(&mut [0; 16]).unwrap();
    let event = Event::new(wd, IN_OPEN, 0, b"").unwrap();
    let result = fail_alloc(|| i.deliver(event));
    assert_eq!(result.delivery, Delivery::Overflow);
    assert_eq!(result.removed, Some((wd, Delivery::Overflow)));
    assert_eq!(i.fionread(), 16);
    drop(i);
    let mut i = u.create().unwrap();
    let wd = i.add_watch(2, IN_OPEN).unwrap();
    assert_eq!(fail_alloc(|| i.remove_watch(wd)), Ok(Delivery::Overflow));
    assert_eq!(i.wd_of(&2), None);
    assert_eq!(i.fionread(), 16);
    let mut bytes = [0; 16];
    no_alloc(|| i.read(&mut bytes).unwrap());
    assert_eq!(i32::from_ne_bytes(bytes[..4].try_into().unwrap()), -1);
    assert_eq!(u32::from_ne_bytes(bytes[4..8].try_into().unwrap()), IN_Q_OVERFLOW);
    drop(i);
    let mut i = u.create().unwrap();
    let wd1 = i.add_watch(10, IN_OPEN).unwrap();
    let wd2 = i.add_watch(20, IN_MODIFY).unwrap();
    let cleared = no_alloc(|| i.clear_watches());
    assert_eq!(cleared.len(), 2);
    assert_eq!((cleared[0].key, cleared[0].wd), (10, wd1));
    assert_eq!((cleared[1].key, cleared[1].wd), (20, wd2));
    assert_eq!(u.usage(), (1, 0));
}
