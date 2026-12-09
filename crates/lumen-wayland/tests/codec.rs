use lumen_wayland::{
    Argument as A, Decoder, Encoder, MAX_FDS, MAX_MESSAGE, MAX_OBJECTS, MAX_OUTGOING, MAX_RECEIVE_FDS, MapError,
    ObjectMap, WireError,
    object::SERVER_ID_START,
    protocol::{self, ArgType, Direction, MessageSpec},
    tables::*,
};
use std::{cell::Cell, collections::VecDeque, rc::Rc};

fn frame(id: u32, opcode: u16, body: &[u32]) -> Vec<u8> {
    let size = 8 + body.len() * 4;
    [id, ((size as u32) << 16) | u32::from(opcode)]
        .into_iter()
        .chain(body.iter().copied())
        .flat_map(u32::to_le_bytes)
        .collect()
}
fn decode(decoder: &mut Decoder, bytes: &[u8]) -> Result<lumen_wayland::Message, WireError> {
    let mut cursor = bytes;
    let message = decoder.next(&mut cursor, &mut VecDeque::new())?;
    assert!(cursor.is_empty());
    Ok(message.expect("complete frame"))
}
fn setup(interface: &'static protocol::Interface, version: u32) -> Decoder {
    let mut decoder = Decoder::new();
    decoder.objects_mut().insert(2, interface, version).unwrap();
    decoder
}
fn sample_args(map: &mut ObjectMap, spec: &MessageSpec, direction: Direction, null: bool) -> Vec<A> {
    let mut args: Vec<A> = spec
        .args
        .iter()
        .map(|arg| match arg.kind {
            ArgType::Int => A::Int(i32::MIN),
            ArgType::Uint => A::Uint(u32::MAX),
            ArgType::Fixed => A::Fixed(-385),
            ArgType::String if null && arg.nullable => A::String(None),
            ArgType::String => A::String(Some(b"abcde".to_vec())),
            ArgType::Array => A::Array(vec![0, 1, 255, 3, 0]),
            ArgType::Fd => A::Fd(123),
            ArgType::NewId => A::NewId(match direction {
                Direction::Request => map.high_water() + 1,
                Direction::Event => SERVER_ID_START,
            }),
            ArgType::Object if null && arg.nullable => A::Object(0),
            ArgType::Object => {
                let id = map.high_water() + 1;
                let interface = arg.interface.and_then(protocol::interface).unwrap_or(&WL_DISPLAY);
                map.insert(id, interface, 1).unwrap();
                A::Object(id)
            }
        })
        .collect();
    let mut next_id = match direction {
        Direction::Request => map.high_water() + 1,
        Direction::Event => SERVER_ID_START,
    };
    for arg in &mut args {
        if let A::NewId(id) = arg {
            *id = next_id;
            next_id += 1;
        }
    }
    args
}

#[test]
fn every_argument_type_round_trips_every_message() {
    let mut seen = [false; 8];
    for interface in INTERFACES {
        for direction in [Direction::Request, Direction::Event] {
            for (opcode, spec) in interface.messages(direction).iter().enumerate() {
                for null in [false, true] {
                    let mut decoder = Decoder::with_direction(direction);
                    decoder.objects_mut().insert(2, interface, interface.version).unwrap();
                    let args = sample_args(decoder.objects_mut(), spec, direction, null);
                    for arg in spec.args {
                        seen[arg.kind as usize] = true;
                    }
                    let mut encoder = Encoder::new();
                    match direction {
                        Direction::Request => encoder.request(decoder.objects(), 2, opcode as u16, args.clone()),
                        Direction::Event => encoder.event(decoder.objects(), 2, opcode as u16, args.clone()),
                    }
                    .unwrap();
                    assert_eq!(&encoder.bytes()[..4], &2u32.to_le_bytes());
                    assert_eq!(u16::from_le_bytes(encoder.bytes()[4..6].try_into().unwrap()), opcode as u16);
                    assert_eq!(
                        u16::from_le_bytes(encoder.bytes()[6..8].try_into().unwrap()) as usize,
                        encoder.bytes().len()
                    );
                    let mut fds = encoder.fds().clone();
                    let decoded = decoder.next(&mut encoder.bytes(), &mut fds).unwrap().unwrap();
                    assert_eq!(decoded.args, args, "{}.{}, {direction:?}", interface.name, spec.name);
                    assert_eq!(decoded.opcode, opcode as u16);
                    decoder.finish().unwrap();
                }
            }
        }
    }
    assert_eq!(seen, [true; 8]);
}

#[test]
fn generated_metadata_has_versions_nullability_enums_and_bind_expansion() {
    assert_eq!(WL_REGISTRY.requests[0].signature, "usun");
    assert_eq!(WL_SURFACE.requests[1].signature, "?oii");
    assert_eq!(WL_SURFACE.requests[8].signature, "3i");
    assert_eq!(WL_SURFACE.requests[8].args[0].enumeration, None);
    assert_eq!(WL_SURFACE.requests[7].args[0].enumeration, Some("wl_output.transform"));
    assert_eq!(XDG_TOPLEVEL.events[2].since, 4);
    assert_eq!(XDG_TOPLEVEL.events[3].since, 5);
    assert!(WL_SURFACE.requests[0].destructor);
    assert_eq!(WlShmFormat::Xrgb8888 as u32, 1);
    assert_eq!(WlShmError::InvalidFd as u32, 2);
    assert_eq!(WlOutputTransform::Flipped270 as u32, 7);
    assert_eq!(XdgSurfaceError::InvalidSerial as u32, 4);
    for interface in INTERFACES {
        for spec in interface.requests.iter().chain(interface.events) {
            assert!((1..=interface.version).contains(&spec.since));
            for arg in spec.args {
                if let Some(name) = arg.interface {
                    assert!(protocol::interface(name).is_some());
                }
                if let Some(name) = arg.enumeration {
                    assert!(INTERFACES.iter().flat_map(|i| i.enums).any(|e| e.name == name));
                }
            }
        }
        for enumeration in interface.enums {
            assert!((1..=interface.version).contains(&enumeration.since));
            for entry in enumeration.entries {
                assert!((enumeration.since..=interface.version).contains(&entry.since));
            }
        }
    }
}

#[test]
fn every_event_is_gated_at_its_since_version() {
    let mut newer = 0;
    for interface in INTERFACES {
        for (opcode, spec) in interface.events.iter().enumerate() {
            for version in 1..=interface.version {
                let mut map = ObjectMap::new();
                map.insert(2, interface, version).unwrap();
                let args = sample_args(&mut map, spec, Direction::Event, false);
                let mut encoder = Encoder::new();
                let result = encoder.event(&map, 2, opcode as u16, args);
                if version < spec.since {
                    newer += 1;
                    assert_eq!(
                        result,
                        Err(WireError::Version {
                            object: map.get(2).unwrap(),
                            opcode: opcode as u16,
                            since: spec.since
                        })
                    );
                    assert!(encoder.bytes().is_empty());
                    assert!(encoder.fds().is_empty());
                } else {
                    assert!(result.is_ok(), "{}.{}, v{version}", interface.name, spec.name);
                }
            }
        }
    }
    assert!(newer > 20);
}

#[test]
fn every_byte_split_and_coalesced_frames_preserve_fd_order() {
    let first = frame(2, 0, &[3, 4096]); // create_pool(new_id, fd, size)
    let second = frame(2, 0, &[4, 8192]);
    let bytes: Vec<_> = first.iter().chain(&second).copied().collect();
    for split in 0..=bytes.len() {
        let mut decoder = setup(&WL_SHM, 1);
        let mut fds = VecDeque::from([11, 22]);
        let mut messages = Vec::new();
        for chunk in [&bytes[..split], &bytes[split..]] {
            let mut cursor = chunk;
            loop {
                let result = decoder.next(&mut cursor, &mut fds).unwrap();
                if let Some(message) = result {
                    messages.push(message);
                } else {
                    break;
                }
                if cursor.is_empty() {
                    break;
                }
            }
        }
        assert_eq!(messages.len(), 2, "split {split}");
        assert_eq!(messages[0].args, vec![A::NewId(3), A::Fd(11), A::Int(4096)]);
        assert_eq!(messages[1].args, vec![A::NewId(4), A::Fd(22), A::Int(8192)]);
        assert_eq!(decoder.queued_fds(), 0);
        decoder.finish().unwrap();
    }
    // Descriptor delivery can accompany a later fragment as well.
    for split in 0..first.len() {
        let mut decoder = setup(&WL_SHM, 1);
        assert!(decoder.next(&mut &first[..split], &mut VecDeque::new()).unwrap().is_none());
        assert!(decoder.next(&mut &first[split..], &mut VecDeque::from([33])).unwrap().is_some());
    }
}

fn assert_display_error(error: WireError, code: u32, message: &str) {
    let error = error.protocol_error().unwrap();
    assert_eq!((error.interface, error.object_id, error.code), ("wl_display", 1, code));
    assert_eq!(error.message, message);
}

#[test]
fn errors_follow_libwayland_order_and_probe_text() {
    let mut short = frame(999, 9, &[]);
    short[6..8].copy_from_slice(&6u16.to_le_bytes());
    assert_display_error(decode(&mut Decoder::new(), &short).unwrap_err(), 0, "invalid object 999");
    short[..4].copy_from_slice(&1u32.to_le_bytes());
    assert_display_error(decode(&mut Decoder::new(), &short).unwrap_err(), 1, "invalid method 9, object wl_display#1");
    short[4..6].copy_from_slice(&0u16.to_le_bytes());
    assert_display_error(
        decode(&mut Decoder::new(), &short).unwrap_err(),
        1,
        "invalid arguments for wl_display#1.sync",
    );
    short[..4].copy_from_slice(&2u32.to_le_bytes());
    short[4..6].copy_from_slice(&8u16.to_le_bytes());
    assert_display_error(
        decode(&mut setup(&WL_SURFACE, 1), &short).unwrap_err(),
        1,
        "invalid method 8 (since 1 < 3), object wl_surface#2",
    );
    assert_display_error(
        decode(&mut Decoder::new(), &frame(1, 1, &[50])).unwrap_err(),
        1,
        "invalid arguments for wl_display#1.get_registry",
    );
    assert_display_error(
        decode(&mut setup(&WL_SHM, 1), &frame(2, 0, &[3, 4096])).unwrap_err(),
        1,
        "invalid arguments for wl_shm#2.create_pool",
    );
    // Framing must wait for an advertised body, even on an unknown object.
    let header = frame(999, 9, &[0]);
    assert!(Decoder::<u32>::new().next(&mut &header[..8], &mut VecDeque::new()).unwrap().is_none());
}

#[test]
fn malformed_lengths_nulls_objects_and_new_ids_are_invalid_arguments() {
    for id in [0, 1, 3, 50, SERVER_ID_START, u32::MAX] {
        assert!(matches!(decode(&mut Decoder::new(), &frame(1, 0, &[id])), Err(WireError::InvalidArguments { .. })));
    }
    for length in [0, 1, 2, 3, 5, u32::MAX] {
        // A non-NUL word also exercises length rounded beyond the frame.
        assert!(matches!(
            decode(&mut setup(&XDG_TOPLEVEL, 1), &frame(2, 2, &[length, 0x41414141])),
            Err(WireError::InvalidArguments { .. })
        ));
    }
    for object_id in [0, 1, 999] {
        // get_xdg_surface requires a known, non-null wl_surface.
        assert!(matches!(
            decode(&mut setup(&XDG_WM_BASE, 1), &frame(2, 2, &[3, object_id])),
            Err(WireError::InvalidArguments { .. })
        ));
    }
    let mut unaligned = frame(1, 0, &[2]);
    unaligned[6..8].copy_from_slice(&11u16.to_le_bytes());
    assert!(matches!(decode(&mut Decoder::new(), &unaligned[..11]), Err(WireError::InvalidArguments { .. })));
    assert!(matches!(decode(&mut Decoder::new(), &frame(1, 0, &[])), Err(WireError::InvalidArguments { .. })));
    // Nullable object and strings, empty non-null strings, and nonzero padding.
    assert_eq!(decode(&mut setup(&WL_SURFACE, 1), &frame(2, 1, &[0, 0, 0])).unwrap().args[0], A::Object(0));
    assert_eq!(
        decode(&mut setup(&XDG_TOPLEVEL, 1), &frame(2, 2, &[1, 0xffffff00])).unwrap().args[0],
        A::String(Some(vec![]))
    );
    // A C string can terminate early, but its last advertised byte must also be NUL.
    assert_eq!(
        decode(&mut setup(&XDG_TOPLEVEL, 1), &frame(2, 2, &[4, 0x00420041])).unwrap().args[0],
        A::String(Some(vec![b'A']))
    );
}

#[test]
fn message_and_fd_limits_close_or_report_no_memory() {
    for size in [4097u16, 4100, 8192, u16::MAX] {
        let mut huge = frame(1, 0, &[]);
        huge[6..8].copy_from_slice(&size.to_le_bytes());
        let error = decode(&mut Decoder::new(), &huge).unwrap_err();
        assert_eq!(error, WireError::OversizedMessage);
        assert!(error.protocol_error().is_none());
    }
    assert!(WireError::Backlog.protocol_error().is_none());
    assert!(WireError::Truncated.protocol_error().is_none());
    let mut decoder = Decoder::<u32>::new();
    let error = decoder.next(&mut &[][..], &mut (0..29).collect()).unwrap_err();
    assert_eq!(error, WireError::TooManyDescriptors);
    assert!(error.protocol_error().is_none());
    let mut decoder = Decoder::<u32>::new();
    for n in [28, 28, 8] {
        assert!(decoder.next(&mut &[][..], &mut (0..n).collect()).unwrap().is_none());
    }
    assert_eq!(decoder.queued_fds(), MAX_FDS);
    assert_display_error(decoder.next(&mut &[][..], &mut VecDeque::from([65])).unwrap_err(), 2, "no memory");
    assert_eq!(decoder.queued_fds(), 0);
    // Exactly 4096 bytes is permitted, including trailing words (libwayland).
    let body = vec![2; (MAX_MESSAGE - 8) / 4];
    assert!(decode(&mut Decoder::new(), &frame(1, 0, &body)).is_ok());
}

#[test]
fn object_high_water_reuse_versions_and_cap() {
    let mut map = ObjectMap::new();
    assert_eq!(map.insert(50, &WL_SURFACE, 1), Err(MapError::InvalidId));
    assert_eq!(map.insert(2, &WL_SURFACE, 0), Err(MapError::InvalidVersion));
    assert_eq!(map.insert(2, &WL_SURFACE, WL_SURFACE.version + 1), Err(MapError::InvalidVersion));
    map.insert(2, &WL_COMPOSITOR, 4).unwrap();
    map.insert_child(3, &WL_SURFACE, 2).unwrap();
    map.insert_child(4, &WL_REGION, 2).unwrap();
    assert_eq!(map.get(3).unwrap().version, 4);
    assert_eq!(map.get(4).unwrap().version, 1);
    for id in [3, 4] {
        map.destroy(id).unwrap();
        assert!(map.get(id).is_none());
        assert_eq!(map.insert(id, &WL_SURFACE, 1), Err(MapError::InvalidId));
        map.delete_id_sent(id).unwrap();
    }
    assert_eq!(map.high_water(), 4);
    // A client reuses its free stack LIFO; high-water does not shrink.
    for id in [4, 3, 5] {
        map.insert(id, &WL_SURFACE, 1).unwrap();
    }
    assert_eq!(map.high_water(), 5);
    assert_eq!(map.delete_id_sent(3), Err(MapError::InvalidId));
    assert_eq!(map.destroy(1), Err(MapError::InvalidId));
    assert_eq!(map.insert(SERVER_ID_START + 1, &WL_BUFFER, 1), Err(MapError::InvalidId));
    map.insert(SERVER_ID_START, &WL_BUFFER, 1).unwrap();
    assert_eq!(map.high_water(), 5);
    for id in 6..MAX_OBJECTS as u32 {
        map.insert(id, &WL_SURFACE, 1).unwrap();
    }
    assert_eq!(map.len(), MAX_OBJECTS);
    assert_eq!(map.insert(MAX_OBJECTS as u32, &WL_SURFACE, 1), Err(MapError::NoMemory));
    map.destroy(3).unwrap();
    map.delete_id_sent(3).unwrap();
    map.insert(MAX_OBJECTS as u32, &WL_SURFACE, 1).unwrap();
}

#[test]
fn reserved_ids_cannot_be_reused_and_capacity_is_a_wire_error() {
    let mut decoder = Decoder::new();
    decode(&mut decoder, &frame(1, 0, &[2])).unwrap();
    assert!(decoder.objects().get(2).is_none());
    assert!(matches!(decode(&mut decoder, &frame(1, 0, &[2])), Err(WireError::InvalidArguments { .. })));
    let mut decoder = Decoder::new();
    for id in 2..=MAX_OBJECTS as u32 {
        decoder.objects_mut().insert(id, &WL_CALLBACK, 1).unwrap();
    }
    assert_eq!(decode(&mut decoder, &frame(1, 0, &[MAX_OBJECTS as u32 + 1])), Err(WireError::NoMemory));
}

#[derive(Debug, PartialEq, Eq)]
struct Token(Rc<Cell<usize>>);
impl Drop for Token {
    fn drop(&mut self) {
        self.0.set(self.0.get() + 1);
    }
}
fn token(count: &Rc<Cell<usize>>) -> Token {
    Token(Rc::clone(count))
}

#[test]
fn descriptors_drop_on_error_eof_backlog_and_disconnect() {
    let count = Rc::new(Cell::new(0));
    let mut decoder = Decoder::new();
    decoder.objects_mut().insert(2, &WL_SHM, 1).unwrap();
    let message = decoder
        .next(&mut &frame(2, 0, &[3, 4096])[..], &mut VecDeque::from([token(&count), token(&count)]))
        .unwrap()
        .unwrap();
    assert_eq!(count.get(), 0);
    drop(message);
    assert_eq!(count.get(), 1);
    drop(decoder);
    assert_eq!(count.get(), 2);
    let mut decoder = Decoder::new();
    decoder.next(&mut &[1][..], &mut VecDeque::from([token(&count)])).unwrap();
    assert_eq!(decoder.finish(), Err(WireError::Truncated));
    assert_eq!(count.get(), 3);
    let mut decoder = Decoder::new();
    assert!(decoder.next(&mut &frame(999, 0, &[])[..], &mut VecDeque::from([token(&count)])).is_err());
    assert_eq!(count.get(), 4);
    // Terminal decoders release newly supplied rights too.
    assert!(decoder.next(&mut &[][..], &mut VecDeque::from([token(&count)])).is_err());
    assert_eq!(count.get(), 5);
    let mut map = ObjectMap::new();
    map.insert(2, &WL_KEYBOARD, 1).unwrap();
    let mut encoder = Encoder::new();
    for _ in 0..MAX_FDS {
        encoder.event(&map, 2, 0, vec![A::Uint(1), A::Fd(token(&count)), A::Uint(1)]).unwrap();
    }
    assert_eq!(encoder.event(&map, 2, 0, vec![A::Uint(1), A::Fd(token(&count)), A::Uint(1)]), Err(WireError::Backlog));
    assert_eq!(count.get(), 6);
    assert!(encoder.consume_sent(1, MAX_RECEIVE_FDS));
    assert_eq!(count.get(), 6 + MAX_RECEIVE_FDS);
    drop(encoder);
    assert_eq!(count.get(), 6 + MAX_FDS);
    // A malformed request can fail after consuming a descriptor. Its partially
    // decoded arguments must be dropped too, not just the decoder's FIFO.
    let mut decoder = Decoder::new();
    decoder.objects_mut().insert(2, &WL_SHM, 1).unwrap();
    assert!(decoder.next(&mut &frame(2, 0, &[3])[..], &mut VecDeque::from([token(&count)])).is_err());
    assert_eq!(count.get(), 7 + MAX_FDS);
}

#[test]
fn encoder_backlog_is_bounded_transactional_and_drains_partial_sends() {
    let mut map = ObjectMap::new();
    map.insert(2, &XDG_TOPLEVEL, 1).unwrap();
    let mut encoder = Encoder::<u32>::new();
    for _ in 0..MAX_OUTGOING / 8 {
        encoder.event(&map, 2, 1, vec![]).unwrap();
    }
    assert_eq!(encoder.bytes().len(), MAX_OUTGOING);
    let before = encoder.bytes().to_vec();
    assert_eq!(encoder.event(&map, 2, 1, vec![]), Err(WireError::Backlog));
    assert_eq!(encoder.bytes(), before);
    assert!(!encoder.consume_sent(MAX_OUTGOING + 1, 0));
    assert!(!encoder.consume_sent(0, 1));
    assert_eq!(encoder.bytes(), before);
    assert!(encoder.consume_sent(3, 0));
    assert_eq!(encoder.bytes(), &before[3..]);
    assert_eq!(encoder.event(&map, 2, 1, vec![]), Err(WireError::Backlog));
    assert!(encoder.consume_sent(5, 0));
    encoder.event(&map, 2, 1, vec![]).unwrap();
    assert!(encoder.consume_sent(MAX_OUTGOING, 0));
    assert!(encoder.bytes().is_empty());
    assert!(matches!(encoder.event(&map, 2, 1, vec![A::Int(1)]), Err(WireError::InvalidArguments { .. })));
    assert_eq!(
        encoder.event(&map, 2, 0, vec![A::Int(1), A::Int(1), A::Array(vec![0; MAX_MESSAGE])]),
        Err(WireError::OversizedMessage)
    );
    assert!(encoder.bytes().is_empty());
}

#[test]
fn title_and_app_id_decode_validate_and_sanitize() {
    for opcode in [2, 3] {
        assert!(matches!(
            decode(&mut setup(&XDG_TOPLEVEL, 1), &frame(2, opcode, &[2, 0xff])),
            Err(WireError::InvalidArguments { .. })
        ));
        assert_eq!(
            decode(&mut setup(&XDG_TOPLEVEL, 1), &frame(2, opcode, &[3, 0x000a41])).unwrap().args[0],
            A::String(Some("A\u{fffd}".as_bytes().to_vec()))
        );
        let mut decoder = setup(&XDG_TOPLEVEL, 1);
        let mut encoder = Encoder::<u32>::new();
        encoder.request(decoder.objects(), 2, opcode, vec![A::String(Some(vec![b'a'; 300]))]).unwrap();
        assert_eq!(decode(&mut decoder, encoder.bytes()).unwrap().args[0], A::String(Some(vec![b'a'; 256])));
    }
}

#[test]
fn partial_sends_do_not_change_string_or_array_padding() {
    let mut map = ObjectMap::new();
    map.insert(2, &WL_OUTPUT, 4).unwrap();
    map.insert(3, &XDG_TOPLEVEL, 1).unwrap();
    for consumed in 1..=11 {
        let mut encoder = Encoder::<u32>::new();
        encoder.event(&map, 2, 4, vec![A::String(Some(b"first".to_vec()))]).unwrap();
        let mut wire = encoder.bytes()[..consumed].to_vec();
        assert!(encoder.consume_sent(consumed, 0));
        encoder.event(&map, 2, 4, vec![A::String(Some(b"second".to_vec()))]).unwrap();
        encoder.event(&map, 3, 0, vec![A::Int(4), A::Int(6), A::Array(vec![1, 2, 3])]).unwrap();
        wire.extend_from_slice(encoder.bytes());
        for split in 0..=wire.len() {
            let mut decoder = Decoder::<u32>::with_direction(Direction::Event);
            decoder.objects_mut().insert(2, &WL_OUTPUT, 4).unwrap();
            decoder.objects_mut().insert(3, &XDG_TOPLEVEL, 1).unwrap();
            let mut messages = Vec::new();
            for chunk in [&wire[..split], &wire[split..]] {
                let mut cursor = chunk;
                while let Some(message) = decoder.next(&mut cursor, &mut VecDeque::new()).unwrap() {
                    messages.push(message);
                }
            }
            assert_eq!(messages.len(), 3, "consumed={consumed}, split={split}");
            assert_eq!(messages[0].args, vec![A::String(Some(b"first".to_vec()))]);
            assert_eq!(messages[1].args, vec![A::String(Some(b"second".to_vec()))]);
            assert_eq!(messages[2].args, vec![A::Int(4), A::Int(6), A::Array(vec![1, 2, 3])]);
            decoder.finish().unwrap();
        }
    }
}

#[test]
fn wire_bytes_match_independent_little_endian_fixtures() {
    let mut decoder = Decoder::<u32>::with_direction(Direction::Event);
    decoder.objects_mut().insert(2, &WL_POINTER, 1).unwrap();
    decoder.objects_mut().insert(3, &WL_KEYBOARD, 1).unwrap();
    decoder.objects_mut().insert(4, &XDG_TOPLEVEL, 1).unwrap();
    let mut encoder = Encoder::<u32>::new();
    encoder.event(decoder.objects(), 2, 2, vec![A::Uint(0xfedcba98), A::Fixed(-385), A::Fixed(513)]).unwrap();
    assert_eq!(encoder.bytes(), frame(2, 2, &[0xfedcba98, 0xfffffe7f, 0x201]));
    assert_eq!(
        decode(&mut decoder, &frame(2, 2, &[0xfedcba98, 0xfffffe7f, 0x201])).unwrap().args,
        vec![A::Uint(0xfedcba98), A::Fixed(-385), A::Fixed(513)]
    );
    assert!(encoder.consume_sent(20, 0));
    encoder.event(decoder.objects(), 3, 0, vec![A::Uint(1), A::Fd(42), A::Uint(4096)]).unwrap();
    assert_eq!(encoder.bytes(), frame(3, 0, &[1, 4096]));
    assert_eq!(encoder.fds(), &VecDeque::from([42]));
    assert!(encoder.consume_sent(16, 1));
    encoder
        .event(decoder.objects(), 4, 0, vec![A::Int(-1), A::Int(0x12345678), A::Array(vec![0xa1, 0xb2, 0xc3])])
        .unwrap();
    assert_eq!(encoder.bytes(), frame(4, 0, &[u32::MAX, 0x12345678, 3, 0x00c3b2a1]));
    assert!(encoder.consume_sent(24, 0));
    encoder.event(decoder.objects(), 1, 0, vec![A::Object(4), A::Uint(2), A::String(Some(b"abcde".to_vec()))]).unwrap();
    assert_eq!(encoder.bytes(), frame(1, 0, &[4, 2, 6, 0x64636261, 0x65]));
    assert_eq!(
        decode(&mut decoder, &frame(1, 0, &[4, 2, 6, 0x64636261, 0x65])).unwrap().args,
        vec![A::Object(4), A::Uint(2), A::String(Some(b"abcde".to_vec()))]
    );
}
