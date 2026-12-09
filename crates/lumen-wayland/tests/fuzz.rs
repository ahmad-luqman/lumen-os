//! One dedicated test binary: allocator accounting excludes the test runner's
//! threads but includes every allocation on the thread exercising the codec.
const MAP_LIMIT: usize = lumen_wayland::SLOT_TABLE_BYTES;
use lumen_wayland::{
    Argument, Decoder, EncodeError, Encoder, MAX_FDS, MAX_MESSAGE, MAX_OBJECTS, MAX_OUTGOING, MAX_TEXT, ObjectMap,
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
    // Signed delta: measured() may start after an allocation was made.
    live: isize,
    peak: usize,
    largest: usize,
}
thread_local! { static COUNTS: Cell<Counts> = const { Cell::new(Counts { active: false, live: 0, peak: 0, largest: 0 }) }; }
fn allocated(size: usize) {
    let _ = COUNTS.try_with(|state| {
        let mut c = state.get();
        if c.active {
            c.live += size as isize;
            c.peak = c.peak.max(c.live.max(0) as usize);
            c.largest = c.largest.max(size);
            state.set(c);
        }
    });
}
fn deallocated(size: usize) {
    let _ = COUNTS.try_with(|state| {
        let mut c = state.get();
        if c.active {
            c.live -= size as isize;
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
            let base = iteration % 5;
            let interface = if event {
                &XDG_TOPLEVEL
            } else {
                match base {
                    0 => &WL_SHM,
                    1 => &XDG_TOPLEVEL,
                    2 => &XDG_WM_BASE,
                    3 => &WL_REGISTRY,
                    _ => &WL_SURFACE,
                }
            };
            decoder.objects_mut().insert(2, interface, 1).unwrap();
            if !event && base == 2 {
                decoder.objects_mut().insert(3, &WL_SURFACE, 1).unwrap();
            }
            if !event && base == 4 {
                decoder.objects_mut().insert(3, &WL_BUFFER, 1).unwrap();
            }
            if iteration % 3 != 0 {
                // Mutate each significant wire path, including raw and sanitised strings,
                // typed/untyped new IDs, required/nullable objects, arrays and fds.
                let (opcode, body): (u16, &[u32]) = if event {
                    (0, &[4, 6, 5, 0xaabbccdd, 0])
                } else {
                    match base {
                        0 => (0, &[3, 4096]),                                      // create_pool
                        1 => (2, &[4, 0x00610a41]),                                // set_title
                        2 => (2, &[4, 3]),                                         // get_xdg_surface(new_id, surface)
                        3 => (0, &[1, 4, 0x00787878, 1, 3]),                       // bind
                        _ => (1, &[if iteration % 2 == 0 { 0 } else { 3 }, 0, 0]), // attach
                    }
                };
                length = 8 + body.len() * 4;
                put(&mut stream, 0, 2);
                put(&mut stream, 4, ((length as u32) << 16) | u32::from(opcode));
                for (i, value) in body.iter().enumerate() {
                    put(&mut stream, 8 + i * 4, *value);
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
            let split = rng.next() as usize % length;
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
            if let Ok(t) = transform::check_transform(t) {
                let _ = transform::to_surface(rect, t, scale, size);
            }
            // Exercise valid scales/transforms as well, with arbitrary rectangles.
            let s = (rng.next() % 16 + 1) as i32;
            let t = (rng.next() % 8) as i32;
            let mapped =
                transform::to_surface(rect, transform::check_transform(t).unwrap(), s, (32 * s, 16 * s)).unwrap();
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
        assert!(counts.largest <= MAP_LIMIT, "iteration {iteration}: {}", counts.largest);
        assert!(counts.peak <= MAP_LIMIT + MAX_MESSAGE * 4, "iteration {iteration}: {}", counts.peak);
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
            assert_eq!(encoder.event(&map, 2, 1, vec![]), Err(EncodeError::Backlog));
        }
        assert_eq!(encoder.batch().0.len(), MAX_OUTGOING);
        map.insert(3, &WL_KEYBOARD, 1).unwrap();
        assert!(encoder.consume_sent(MAX_OUTGOING, 0));
        for n in 0..MAX_FDS {
            encoder.event(&map, 3, 0, vec![Argument::Uint(1), Argument::Fd(n as u32), Argument::Uint(1)]).unwrap();
        }
        assert_eq!(
            encoder.event(&map, 3, 0, vec![Argument::Uint(1), Argument::Fd(99), Argument::Uint(1)]),
            Err(EncodeError::Backlog)
        );
        drop(encoder);
        let mut encoder = Encoder::<u32>::new();
        for id in 4..20_000 {
            map.insert(id, &WL_CALLBACK, 1).unwrap();
            map.destroy(id).unwrap();
            encoder.delete_id(&mut map, id).unwrap();
            assert!(encoder.consume_sent(12, 0));
        }
        assert_eq!(map.len(), 3);
    });
    assert_eq!(counts.live, 0);
    assert!(counts.largest <= MAP_LIMIT);
    assert!(counts.peak <= MAP_LIMIT + MAX_OUTGOING + MAX_OUTGOING / 2 + MAX_MESSAGE);
}

#[derive(Debug)]
struct FdToken(std::rc::Rc<Cell<usize>>);
impl FdToken {
    fn new(live: &std::rc::Rc<Cell<usize>>) -> Self {
        live.set(live.get() + 1);
        Self(std::rc::Rc::clone(live))
    }
}
impl Drop for FdToken {
    fn drop(&mut self) {
        self.0.set(self.0.get() - 1);
    }
}

#[test]
fn seeded_fd_conservation_across_chunks_errors_and_disconnect() {
    // Kills leaked/doubled descriptors in delivery, partial parsing, errors and EOF.
    let mut rng = Rng(0x694f_d701_cafe_0042);
    let mut successes = 0;
    let mut failures = 0;
    for iteration in 0..20_000 {
        let live = std::rc::Rc::new(Cell::new(0));
        {
            let mut decoder = Decoder::new();
            decoder.objects_mut().insert(2, &WL_SHM, 1).unwrap();
            let count = rng.next() as usize % 8 + 1;
            let mut stream = vec![0; count * 16];
            for n in 0..count {
                put(&mut stream, n * 16, 2);
                put(&mut stream, n * 16 + 4, 16 << 16);
                put(&mut stream, n * 16 + 8, n as u32 + 3);
                put(&mut stream, n * 16 + 12, 4096);
            }
            if iteration % 3 == 0 {
                let index = rng.next() as usize % stream.len();
                stream[index] ^= 1 << (rng.next() % 8);
            }
            if iteration % 5 == 0 {
                stream.truncate(rng.next() as usize % stream.len());
            }
            let mut kept = Vec::new();
            let mut offset = 0;
            let mut incoming = VecDeque::new();
            if iteration % 2 == 0 {
                incoming.extend((0..count).map(|_| FdToken::new(&live)));
            }
            while offset < stream.len() {
                let end = (offset + 1 + rng.next() as usize % 23).min(stream.len());
                incoming.extend((0..rng.next() % 4).map(|_| FdToken::new(&live)));
                let mut cursor = &stream[offset..end];
                loop {
                    let result = decoder.next(&mut cursor, &mut incoming);
                    let stop = match result {
                        Ok(Some(mut message)) => {
                            successes += 1;
                            decoder.objects_mut().insert(message.new_id(0).unwrap(), &WL_SHM_POOL, 1).unwrap();
                            kept.push(message.take_fd(1).unwrap());
                            false
                        }
                        Ok(None) => {
                            assert!(cursor.is_empty());
                            true
                        }
                        Err(_) => {
                            failures += 1;
                            true
                        }
                    };
                    assert!(incoming.is_empty());
                    assert_eq!(live.get(), kept.len() + decoder.queued_fds());
                    if rng.next().is_multiple_of(4) {
                        kept.pop();
                    }
                    assert_eq!(live.get(), kept.len() + decoder.queued_fds());
                    if stop {
                        break;
                    }
                }
                offset = end;
            }
            // An empty truncated stream may still have an unsubmitted receive queue.
            drop(incoming);
            let _ = decoder.finish();
            assert_eq!(live.get(), kept.len());
        }
        assert_eq!(live.get(), 0, "iteration {iteration}");
    }
    assert!(successes > 1000);
    assert!(failures > 1000);
}

#[test]
fn encoder_storage_is_preallocated_and_compacts_in_place() {
    let mut map = ObjectMap::new();
    map.insert(2, &XDG_TOPLEVEL, 1).unwrap();
    let mut encoder = Encoder::<u32>::new();
    let counts = measured(|| {
        for _ in 0..MAX_OUTGOING / 8 {
            encoder.event(&map, 2, 1, vec![]).unwrap();
        }
        assert!(encoder.consume_sent(3, 0));
        assert!(encoder.consume_sent(5, 0));
        encoder.event(&map, 2, 1, vec![]).unwrap();
        assert_eq!(encoder.batch().0.len(), MAX_OUTGOING);
    });
    assert_eq!(counts.largest, 0, "encoder grew after new()");
}

#[test]
fn seeded_encoder_partial_sends_preserve_order_and_tokens() {
    for seed in 1..=128u64 {
        let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        let live = std::rc::Rc::new(Cell::new(0));
        let mut client = Decoder::with_direction(Direction::Event);
        client.objects_mut().insert(2, &WL_KEYBOARD, 1).unwrap();
        client.objects_mut().insert(3, &WL_CALLBACK, 1).unwrap();
        client.objects_mut().insert(4, &XDG_TOPLEVEL, 1).unwrap();
        let mut encoder = Encoder::new();
        let mut expected = VecDeque::new();
        let mut accepted_fds = 0;
        let mut delivered_fds = 0;
        let mut sequence = 0;
        for step in 0..2000 {
            // Bound outstanding rights across both peers, including already-sent
            // rights awaiting their frame: the decoder has its own 64-fd limit.
            if !rng.next().is_multiple_of(3) && accepted_fds - delivered_fds < MAX_FDS {
                let kind = rng.next() % 3;
                let array_len = rng.next() as usize % 4001;
                let (id, args) = match kind {
                    0 => (
                        2,
                        vec![
                            Argument::Uint(1),
                            Argument::Fd((sequence, FdToken::new(&live))),
                            Argument::Uint(sequence),
                        ],
                    ),
                    1 => (3, vec![Argument::Uint(sequence)]),
                    _ => {
                        (4, vec![Argument::Int(sequence as i32), Argument::Int(1), Argument::Array(vec![7; array_len])])
                    }
                };
                match encoder.event(client.objects(), id, 0, args) {
                    Ok(()) => {
                        expected.push_back((id, sequence, array_len));
                        sequence += 1;
                        accepted_fds += usize::from(id == 2);
                    }
                    Err(EncodeError::Backlog) => {}
                    Err(error) => panic!("seed {seed}, step {step}: {error:?}"),
                }
                assert_eq!(live.get(), accepted_fds - delivered_fds);
            } else {
                send_encoder_chunk(&mut encoder, &mut client, &mut expected, &live, &mut rng, &mut delivered_fds);
                assert_eq!(live.get(), accepted_fds - delivered_fds, "seed {seed}, step {step}");
            }
        }
        while !encoder.batch().0.is_empty() {
            send_encoder_chunk(&mut encoder, &mut client, &mut expected, &live, &mut rng, &mut delivered_fds);
            assert_eq!(live.get(), accepted_fds - delivered_fds, "seed {seed}");
        }
        assert!(expected.is_empty(), "seed {seed}: lost frames");
        assert_eq!(accepted_fds, delivered_fds, "seed {seed}: lost rights");
        client.finish().unwrap();
        drop(encoder);
        drop(client);
        assert_eq!(live.get(), 0, "seed {seed}: leaked tokens");
    }
}

fn send_encoder_chunk(
    encoder: &mut Encoder<(u32, FdToken)>,
    client: &mut Decoder<(u32, FdToken)>,
    expected: &mut VecDeque<(u32, u32, usize)>,
    live: &std::rc::Rc<Cell<usize>>,
    rng: &mut Rng,
    delivered_fds: &mut usize,
) {
    let (bytes, fds) = encoder.batch();
    assert!(fds.len() <= lumen_wayland::MAX_RECEIVE_FDS);
    if bytes.is_empty() {
        assert!(fds.is_empty());
        return;
    }
    let sent = match rng.next() % 3 {
        0 => 1,
        1 => bytes.len(),
        _ => 1 + rng.next() as usize % bytes.len(),
    };
    let rights = fds.len();
    let chunk = bytes[..sent].to_vec();
    // Model sendmsg ownership: the receiver gets new tokens for the same rights,
    // then consume_sent drops all sender tokens attached to this send.
    let mut incoming = fds.iter().map(|(id, _)| (*id, FdToken::new(live))).collect();
    assert!(encoder.consume_sent(sent, rights));
    let mut cursor = chunk.as_slice();
    while let Some(mut message) = client.next(&mut cursor, &mut incoming).unwrap() {
        let (id, sequence, array_len) = expected.pop_front().expect("unexpected frame");
        assert_eq!(message.object.id, id);
        match id {
            2 => {
                assert_eq!(message.take_fd(1).unwrap().0, sequence);
                assert_eq!(message.uint(2).unwrap(), sequence);
                *delivered_fds += 1;
            }
            3 => assert_eq!(message.uint(0).unwrap(), sequence),
            4 => {
                assert_eq!(message.int(0).unwrap(), sequence as i32);
                let array = message.array(2).unwrap();
                assert_eq!(array.len(), array_len);
                assert!(array.iter().all(|byte| *byte == 7));
            }
            _ => unreachable!(),
        }
    }
    assert!(cursor.is_empty());
    assert!(incoming.is_empty());
}
