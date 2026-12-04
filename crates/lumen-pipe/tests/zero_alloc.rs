//! Verifies that `Pipe::read`, `Pipe::peek`, `Peeked::commit`,
//! `Peeked::commit_prefix`, `Pipe::write`, `WriteProgress::step`, `next_copy`, `free_slots`, `fionread`,
//! readiness predicates, and no-op/failing `set_capacity` perform zero heap
//! allocations, using a counting global allocator in its own test binary (as
//! in `crates/lumen-app-api/tests/decode_peak.rs`).

use std::alloc::{GlobalAlloc, Layout, System};
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicUsize, Ordering};

use lumen_pipe::{
    ChunkError, Consumed, DEFAULT_MAX_CAPACITY, PAGE_SIZE, PIPE_BUF, PeekOutcome, Pipe, ReadOutcome, Released, Resized,
    SetCapacityError, WriteOutcome, WriteProgress, WriteStep,
};

struct Counting;

static ALLOCS: AtomicUsize = AtomicUsize::new(0);

// SAFETY: Every method delegates directly to `System`, upholding
// `GlobalAlloc`'s safety contract; the atomic counter only observes calls.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::SeqCst);
        // SAFETY: Caller upholds `GlobalAlloc::alloc` preconditions.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::SeqCst);
        // SAFETY: Caller upholds `GlobalAlloc::alloc_zeroed` preconditions.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOCS.fetch_add(1, Ordering::SeqCst);
        // SAFETY: Caller upholds `GlobalAlloc::realloc` preconditions.
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: Caller upholds `GlobalAlloc::dealloc` preconditions.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static A: Counting = Counting;

fn count_allocs<T>(f: impl FnOnce() -> T) -> (T, usize) {
    let before = ALLOCS.load(Ordering::SeqCst);
    let out = f();
    let after = ALLOCS.load(Ordering::SeqCst);
    (out, after - before)
}

#[test]
fn read_and_write_perform_zero_allocations() {
    // Positive control: constructing and resizing a Pipe do allocate.
    let (mut pipe, init_allocs) = count_allocs(|| Pipe::try_new().unwrap());
    assert!(init_allocs >= 1, "expected Pipe::try_new() to allocate its ring buffer");

    let (resized, resize_allocs) = count_allocs(|| pipe.set_capacity(2 * PAGE_SIZE, DEFAULT_MAX_CAPACITY));
    assert_eq!(resized, Ok(Resized { capacity: 2 * PAGE_SIZE, wake_writers: false }));
    assert!(resize_allocs >= 1, "expected changing capacity to allocate");

    // Pre-allocate scratch buffers outside the zero-allocation region.
    let atomic_buf = [0xABu8; PIPE_BUF];
    let large_buf = [0xCDu8; PIPE_BUF + 1024];
    let mut read_buf = [0u8; 3000];

    let mut other = Pipe::try_new().unwrap();
    let (_, io_allocs) = count_allocs(|| {
        // Repeatedly wrap the slot indices, preserving a partial first page.
        for _ in 0..32 {
            assert_eq!(pipe.write(&[0x11; 3500]), WriteOutcome::Wrote(3500));
            assert_eq!(pipe.read(&mut read_buf), ReadOutcome::Read(3000));
            assert_eq!(pipe.write(&atomic_buf), WriteOutcome::Wrote(PIPE_BUF));
            assert!(!pipe.writable());
            assert_eq!(pipe.write(&large_buf), WriteOutcome::WouldBlock);
            assert_eq!(pipe.fionread(), 500 + PIPE_BUF);
            assert_eq!(
                pipe.set_capacity(2 * PAGE_SIZE, DEFAULT_MAX_CAPACITY),
                Ok(Resized { capacity: 2 * PAGE_SIZE, wake_writers: false })
            );
            assert_eq!(pipe.set_capacity(PAGE_SIZE, DEFAULT_MAX_CAPACITY), Err(SetCapacityError::Busy));
            assert_eq!(
                pipe.set_capacity(DEFAULT_MAX_CAPACITY + 1, DEFAULT_MAX_CAPACITY),
                Err(SetCapacityError::OverLimit)
            );
            assert_eq!(pipe.set_capacity((1usize << 31) + 1, DEFAULT_MAX_CAPACITY), Err(SetCapacityError::Invalid));
            let PeekOutcome::Data(peeked) = pipe.peek(&mut read_buf) else {
                panic!("data");
            };
            assert_eq!(peeked.commit_prefix(200), Consumed { n: 200, wake_writers: true });
            let PeekOutcome::Data(peeked) = pipe.peek(&mut read_buf) else {
                panic!("data");
            };
            assert_eq!(peeked.commit(), Consumed { n: 3000, wake_writers: true });
            assert_eq!(pipe.read(&mut read_buf), ReadOutcome::Read(1396));
            assert!(pipe.is_empty());
        }

        // Exercise WriteProgress::step across Continue, NeedSpace (partial and
        // zero), ChunkError, and Done with zero allocations.
        let mut progress = WriteProgress::new(3 * PIPE_BUF);
        assert_eq!(pipe.free_slots(), 2);
        assert_eq!(progress.next_copy(&pipe, PAGE_SIZE), 0..PAGE_SIZE);
        assert_eq!(progress.step(&mut pipe, &[]), Err(ChunkError::Empty));
        assert_eq!(progress.step(&mut pipe, &atomic_buf), Ok(WriteStep::Continue { wrote_now: PIPE_BUF }));
        assert_eq!(progress.step(&mut pipe, &atomic_buf), Ok(WriteStep::NeedSpace { wrote_now: PIPE_BUF }));
        assert_eq!(progress.step(&mut pipe, &atomic_buf), Ok(WriteStep::NeedSpace { wrote_now: 0 }));
        assert_eq!(pipe.read(&mut read_buf), ReadOutcome::Read(3000));
        assert_eq!(pipe.read(&mut read_buf), ReadOutcome::Read(3000));
        assert_eq!(
            progress.step(&mut pipe, &atomic_buf),
            Ok(WriteStep::Done { total: 3 * PIPE_BUF, wake_next_writer: false })
        );

        // Drain the rest (bounded).
        for _ in 0..16 {
            if pipe.is_empty() {
                break;
            }
            let _ = pipe.read(&mut read_buf);
        }
        assert!(pipe.is_empty());

        assert_eq!(pipe.push_slot(b"piece", 17), WriteOutcome::Wrote(5));
        assert_eq!(lumen_pipe::tee_slots(&pipe, &mut other, 2), 2);
        assert_eq!(lumen_pipe::move_slots(&mut pipe, &mut other, 5).n, 5);
        assert_eq!(other.read(&mut read_buf), ReadOutcome::Read(7));

        // Open/release ends, EOF, and Broken paths.
        pipe.open_writer();
        assert_eq!(pipe.release_writer(), Released::Remaining(NonZeroUsize::new(1).unwrap()));
        assert_eq!(pipe.release_writer(), Released::Last);
        assert_eq!(pipe.release_writer(), Released::Underflow);
        assert!(pipe.reader_hung_up());
        assert_eq!(pipe.read(&mut read_buf), ReadOutcome::Eof);

        assert_eq!(pipe.release_reader(), Released::Last);
        assert!(pipe.writer_error());
        assert_eq!(pipe.write(&atomic_buf), WriteOutcome::Broken);
        let mut broken_prog = WriteProgress::new(PIPE_BUF);
        assert_eq!(broken_prog.step(&mut pipe, &atomic_buf), Ok(WriteStep::Broken { written: 0 }));
    });

    assert_eq!(io_allocs, 0, "expected zero heap allocations during pipe I/O, got {io_allocs}");
}
