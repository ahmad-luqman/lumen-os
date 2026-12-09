//! One dedicated test binary: allocator accounting excludes the test runner's
//! threads but includes every allocation on the thread exercising the codec.
use lumen_wayland::{
    Argument, Decoder, Encoder, MAX_FDS, MAX_MESSAGE, MAX_OBJECTS, MAX_OUTGOING, MAX_TEXT, ObjectMap, WireError,
    damage::{MAX_RECTS, Rect, Region},
    protocol::Direction,
    sanitize_text,
    shm::BufferLayout,
    tables::*,
    transform,
};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    cell::Cell,
    collections::VecDeque,
};

struct Counting;
#[derive(Clone, Copy, Default)]
struct Counts {
    active: bool,
    live: usize,
    peak: usize,
    largest: usize,
}
thread_local! { static COUNTS: Cell<Counts> = const { Cell::new(Counts { active: false, live: 0, peak: 0, largest: 0 }) }; }
fn allocated(size: usize) {
    let _ = COUNTS.try_with(|state| {
        let mut c = state.get();
        if c.active {
            c.live += size;
            c.peak = c.peak.max(c.live);
            c.largest = c.largest.max(size);
            state.set(c);
        }
    });
}
fn deallocated(size: usize) {
    let _ = COUNTS.try_with(|state| {
        let mut c = state.get();
        if c.active {
            c.live -= size;
            state.set(c);
        }
    });
}
// SAFETY: every allocation/deallocation forwards the identical pointer and
// layout to System; the TLS accounting stores integers and never allocates.
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // SAFETY: the caller supplies a valid allocator layout.
        let pointer = unsafe { System.alloc(layout) };
        if !pointer.is_null() {
            allocated(layout.size());
        }
        pointer
    }
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        deallocated(layout.size());
        // SAFETY: pointer and layout are unchanged from the caller's allocation.
        unsafe { System.dealloc(pointer, layout) };
    }
    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        // SAFETY: the original allocation and requested size come from the caller.
        let result = unsafe { System.realloc(pointer, layout, size) };
        if !result.is_null() {
            deallocated(layout.size());
            allocated(size);
        }
        result
    }
}
#[global_allocator]
static ALLOCATOR: Counting = Counting;

fn measured(f: impl FnOnce()) -> Counts {
    COUNTS.with(|c| c.set(Counts { active: true, ..Counts::default() }));
    f();
    COUNTS.with(|state| {
        let c = state.get();
        state.set(Counts::default());
        c
    })
}
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 16) as u32
    }
    fn int(&mut self) -> i32 {
        let n = self.next();
        match n % 8 {
            0 => i32::MIN,
            1 => i32::MAX,
            2 => 0,
            3 => -1,
            _ => n as i32,
        }
    }
}
fn put(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
}

#[test]
fn seeded_10000_streams_and_helpers_stay_within_allocation_limits() {
    let mut rng = Rng(0xbadc_0ffe_f00d_0694);
    let mut successes = 0;
    let mut failures = 0;
    for iteration in 0..10_000 {
        let counts = measured(|| {
            let mut stream = [0u8; MAX_MESSAGE];
            let mut length = (rng.next() as usize % MAX_MESSAGE).max(1);
            for byte in &mut stream[..length] {
                *byte = rng.next() as u8;
            }
            let event = iteration % 7 == 0;
            let direction = if event { Direction::Event } else { Direction::Request };
            let mut decoder = Decoder::with_direction(direction);
            let interface = if event { &XDG_TOPLEVEL } else { &WL_SHM };
            decoder.objects_mut().insert(2, interface, 1).unwrap();
            if iteration % 3 != 0 {
                // Start with valid create_pool or an event containing an array,
                // then mutate header, ID, length, contents, or truncate it.
                length = if event { 28 } else { 16 };
                put(&mut stream, 0, 2);
                put(&mut stream, 4, (length as u32) << 16);
                if event {
                    put(&mut stream, 8, 4);
                    put(&mut stream, 12, 6);
                    put(&mut stream, 16, 5);
                    put(&mut stream, 20, 0xaabbccdd);
                    put(&mut stream, 24, 0);
                } else {
                    put(&mut stream, 8, 3);
                    put(&mut stream, 12, 4096);
                }
                match iteration % 6 {
                    0 | 1 => {}
                    2 => {
                        let index = rng.next() as usize % length;
                        stream[index] ^= 1 << (rng.next() % 8);
                    }
                    3 => put(&mut stream, 4, rng.next()),
                    4 => length = (rng.next() as usize % length).max(1),
                    _ => put(&mut stream, 8, rng.next()),
                }
            }
            let mut fds = VecDeque::new();
            for fd in 0..(rng.next() % 31) {
                fds.push_back(fd);
            }
            let split = if length == 0 { 0 } else { rng.next() as usize % length };
            let mut terminal = false;
            let mut delivered = false;
            for chunk in [&stream[..split], &stream[split..length]] {
                if terminal {
                    break;
                }
                let mut cursor = chunk;
                loop {
                    let before = cursor.len();
                    match decoder.next(&mut cursor, &mut fds) {
                        Ok(Some(message)) => {
                            delivered = true;
                            assert!(message.args.len() <= 20);
                            assert!(cursor.len() < before || before == 0);
                        }
                        Ok(None) => {
                            assert!(cursor.is_empty());
                            break;
                        }
                        Err(_) => {
                            terminal = true;
                            break;
                        }
                    }
                    assert!(decoder.buffered_bytes() <= MAX_MESSAGE);
                    assert!(decoder.queued_fds() <= MAX_FDS);
                    assert!(decoder.objects().len() <= MAX_OBJECTS);
                    if cursor.is_empty() {
                        break;
                    }
                }
            }
            if decoder.finish().is_err() {
                terminal = true;
            }
            assert!(delivered || terminal);
            if delivered {
                successes += 1;
            } else {
                failures += 1;
            }

            let pool = u64::from(rng.next());
            let offset = rng.int();
            let width = rng.int();
            let height = rng.int();
            let stride = rng.int();
            let format = rng.next() % 4;
            if let Ok(layout) = BufferLayout::new(pool, offset, width, height, stride, format) {
                assert!(offset >= 0 && width > 0 && height > 0 && stride > 0 && format <= 1);
                assert!(i64::from(stride) >= i64::from(width) * 4);
                assert_eq!(layout.end(), offset as u64 + stride as u64 * height as u64);
                assert!(layout.end() <= pool);
                assert!(layout.row_offset(height as u32 - 1).unwrap() < pool);
            }
            let rect = Rect::new(rng.int(), rng.int(), rng.int(), rng.int());
            let size = (rng.int(), rng.int());
            let scale = rng.int();
            let t = rng.int();
            let _ = transform::check_scale(scale);
            let _ = transform::check_transform(t);
            let _ = transform::check_size(scale, size);
            let _ = transform::to_surface(rect, t, scale, size);
            // Exercise valid scales/transforms as well, with arbitrary rectangles.
            let s = (rng.next() % 16 + 1) as i32;
            let t = (rng.next() % 8) as i32;
            let mapped = transform::to_surface(rect, t, s, (32 * s, 16 * s)).unwrap();
            let surface = if t % 2 == 0 { (32, 16) } else { (16, 32) };
            assert_eq!(mapped, mapped.clip(surface));
            let mut region = Region::new(size);
            for _ in 0..40 {
                region.add(Rect::new(rng.int(), rng.int(), rng.int(), rng.int()));
            }
            assert!(region.rectangles().len() <= MAX_RECTS);
            for rect in region.rectangles() {
                assert_eq!(*rect, rect.clip(size));
            }
            let raw = &stream[..length];
            if let Ok(text) = sanitize_text(raw) {
                assert!(text.len() <= MAX_TEXT);
                assert!(!text.chars().any(char::is_control));
            }
        });
        assert_eq!(counts.live, 0, "iteration {iteration}: retained allocations");
        // A map's fixed slots dominate. No client length may trigger even one
        // larger allocation; all other decoder/helper storage has a separate budget.
        let map_limit = MAX_OBJECTS * 2 * std::mem::size_of::<lumen_wayland::Object>();
        assert!(counts.largest <= map_limit, "iteration {iteration}: {}", counts.largest);
        assert!(counts.peak <= map_limit + MAX_MESSAGE * 4, "iteration {iteration}: {}", counts.peak);
    }
    assert!(successes > 500, "must exercise successful parsing, not just reject noise");
    assert!(failures > 500);

    // Force outgoing bytes/fds past their limits under the same allocator, and
    // keep the high-water mark climbing without accumulating map allocations.
    let counts = measured(|| {
        let mut map = ObjectMap::new();
        map.insert(2, &XDG_TOPLEVEL, 1).unwrap();
        let mut encoder = Encoder::<u32>::new();
        for _ in 0..MAX_OUTGOING / 8 {
            encoder.event(&map, 2, 1, vec![]).unwrap();
        }
        for _ in 0..100 {
            assert_eq!(encoder.event(&map, 2, 1, vec![]), Err(WireError::Backlog));
        }
        assert_eq!(encoder.bytes().len(), MAX_OUTGOING);
        map.insert(3, &WL_KEYBOARD, 1).unwrap();
        assert!(encoder.consume_sent(MAX_OUTGOING, 0));
        for n in 0..MAX_FDS {
            encoder.event(&map, 3, 0, vec![Argument::Uint(1), Argument::Fd(n as u32), Argument::Uint(1)]).unwrap();
        }
        assert_eq!(
            encoder.event(&map, 3, 0, vec![Argument::Uint(1), Argument::Fd(99), Argument::Uint(1)]),
            Err(WireError::Backlog)
        );
        for id in 4..20_000 {
            map.insert(id, &WL_CALLBACK, 1).unwrap();
            map.destroy(id).unwrap();
            map.delete_id_sent(id).unwrap();
        }
        assert_eq!(map.len(), 3);
    });
    assert_eq!(counts.live, 0);
    let map_limit = MAX_OBJECTS * 2 * std::mem::size_of::<lumen_wayland::Object>();
    assert!(counts.largest <= map_limit);
    assert!(counts.peak <= map_limit + MAX_OUTGOING + MAX_MESSAGE);
}
