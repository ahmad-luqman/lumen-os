use lumen_wayland::{
    InvalidText, Serial,
    damage::{MAX_RECTS, Rect, Region},
    sanitize_text,
    shm::{BufferLayout, LayoutError},
    transform::{TransformError, check_scale, check_size, check_transform, to_surface},
};

#[test]
fn shm_layout_checks_every_boundary_and_libwayland_error_text() {
    for format in [0, 1] {
        let layout = BufferLayout::new(36, 4, 3, 2, 16, format).unwrap();
        assert_eq!(
            (layout.offset(), layout.width(), layout.height(), layout.stride(), layout.format(), layout.end()),
            (4, 3, 2, 16, format, 36)
        );
        assert_eq!(layout.row_offset(0), Some(4));
        assert_eq!(layout.row_offset(1), Some(20));
        assert_eq!(layout.row_offset(2), None);
        assert_eq!(layout.row_offset(u32::MAX), None);
    }
    for (pool, offset, width, height, stride) in [
        (35, 4, 3, 2, 16),
        (100, -1, 1, 1, 4),
        (100, 0, 0, 1, 4),
        (100, 0, -1, 1, 4),
        (100, 0, 1, 0, 4),
        (100, 0, 1, -1, 4),
        (100, 0, 1, 1, -1),
        (100, 0, 1, 1, 0),
        (100, 0, 3, 1, 11),
        (u64::MAX, 0, i32::MAX, 1, i32::MAX),
        (u64::MAX, 0, 1, 2, i32::MAX),
        (0, 0, 1, 1, 4),
    ] {
        assert_eq!(
            BufferLayout::new(pool, offset, width, height, stride, 0),
            Err(LayoutError::Stride { width, height, stride })
        );
    }
    assert_eq!(BufferLayout::new(4, 0, 1, 1, 4, 2), Err(LayoutError::Format(2)));
    // Both bad: format wins, as in wayland-shm.c.
    let error = BufferLayout::new(0, -1, -1, -1, -1, 0x34325258).unwrap_err().protocol_error(7);
    assert_eq!((error.interface, error.object_id, error.code), ("wl_shm_pool", 7, 0));
    assert_eq!(error.message, "invalid format 0x34325258");
    assert_eq!(LayoutError::Format(0x34325258).protocol_error(7), error);
    let error = BufferLayout::new(100, 0, 3, 1, 11, 0).unwrap_err().protocol_error(7);
    assert_eq!(error.code, 1);
    assert_eq!(error.message, "invalid width, height or stride (3x1, 11)");
    assert_eq!(
        LayoutError::Stride { width: 1, height: 1, stride: -1 }.protocol_error(7).message,
        "invalid width, height or stride (1x1, 4294967295)"
    );
    assert!(BufferLayout::new(u64::MAX, i32::MAX, 1, 1, i32::MAX, 0).is_ok());
}

#[test]
fn all_eight_inverse_transforms_match_hand_worked_rectangles() {
    // Buffer 12x8, damage corners (2,1)..(5,3). Inverse 90 maps
    // (x,y) -> (8-y,x), inverse 270 -> (y,12-x). Flips precede
    // the forward rotation, so flipped90 simply swaps x and y.
    let expected = [
        Rect::new(2, 1, 3, 2),
        Rect::new(5, 2, 2, 3),
        Rect::new(7, 5, 3, 2),
        Rect::new(1, 7, 2, 3),
        Rect::new(7, 1, 3, 2),
        Rect::new(1, 2, 2, 3),
        Rect::new(2, 5, 3, 2),
        Rect::new(5, 7, 2, 3),
    ];
    let scaled = [
        Rect::new(1, 0, 2, 2),
        Rect::new(2, 1, 2, 2),
        Rect::new(3, 2, 2, 2),
        Rect::new(0, 3, 2, 2),
        Rect::new(3, 0, 2, 2),
        Rect::new(0, 1, 2, 2),
        Rect::new(1, 2, 2, 2),
        Rect::new(2, 3, 2, 2),
    ];
    for t in 0..8 {
        assert_eq!(
            to_surface(Rect::new(2, 1, 3, 2), check_transform(t).unwrap(), 1, (12, 8)),
            Ok(expected[t as usize])
        );
        assert_eq!(to_surface(Rect::new(2, 1, 3, 2), check_transform(t).unwrap(), 2, (12, 8)), Ok(scaled[t as usize]));
        let size = if t % 2 == 0 { (6, 4) } else { (4, 6) };
        assert_eq!(
            to_surface(Rect::new(-2, -3, 100, 100), check_transform(t).unwrap(), 2, (12, 8)),
            Ok(Rect::new(0, 0, size.0, size.1))
        );
    }
}

#[test]
fn transform_validation_and_extremes_never_overflow() {
    for scale in [i32::MIN, -1, 0] {
        assert_eq!(check_scale(scale), Err(TransformError::Scale(scale)));
    }
    for scale in [1, 2, i32::MAX] {
        check_scale(scale).unwrap();
    }
    for transform in [i32::MIN, -1, 8, i32::MAX] {
        assert_eq!(check_transform(transform), Err(TransformError::Transform(transform)));
    }
    for transform in 0..8 {
        check_transform(transform).unwrap();
    }
    for size in [(3, 2), (2, 3), (0, 2), (-2, 2)] {
        assert!(check_size(2, size).is_err());
    }
    check_size(2, (4, 6)).unwrap();
    assert_eq!(check_size(0, (1, 1)), Err(TransformError::Scale(0)));
    for t in 0..8 {
        assert_eq!(
            to_surface(
                Rect::new(0, 0, i32::MAX, i32::MAX),
                check_transform(t).unwrap(),
                i32::MAX,
                (i32::MAX, i32::MAX)
            ),
            Ok(Rect::new(0, 0, 1, 1))
        );
        assert_eq!(
            to_surface(Rect::new(i32::MAX, i32::MIN, i32::MAX, i32::MAX), check_transform(t).unwrap(), 1, (12, 8)),
            Ok(Rect::default())
        );
    }
    let scale = check_scale(0).unwrap_err().protocol_error(9);
    assert_eq!((scale.interface, scale.object_id, scale.code), ("wl_surface", 9, 0));
    assert_eq!(scale.message, "buffer scale must be at least one ('0' specified)");
    let transform = check_transform(-1).unwrap_err().protocol_error(9);
    assert_eq!(transform.code, 1);
    assert_eq!(transform.message, "buffer transform must be a valid transform ('-1' specified)");
    assert_eq!(check_size(2, (3, 2)).unwrap_err().protocol_error(9).code, 2);
}

#[test]
fn damage_clips_and_collapses_without_losing_coverage() {
    let mut region = Region::new((128, 128));
    for i in 0..MAX_RECTS as i32 {
        region.add(Rect::new(i * 2, i * 3, 1, 1));
    }
    assert_eq!(region.rectangles().len(), MAX_RECTS);
    region.add(Rect::new(10, 10, 1, 1));
    assert_eq!(region.rectangles(), &[Rect::new(0, 0, 63, 94)]);
    region.add(Rect::new(100, 100, 50, 50));
    assert_eq!(region.rectangles(), &[Rect::new(0, 0, 128, 128)]);
    region.add(Rect::new(i32::MIN, i32::MIN, i32::MAX, i32::MAX));
    assert_eq!(region.rectangles(), &[Rect::new(0, 0, 128, 128)]);
    region.clear();
    assert!(region.rectangles().is_empty());
    region.add(Rect::new(-3, -5, 8, 9));
    region.add(Rect::new(120, 125, 100, 100));
    region.add(Rect::new(1, 1, -1, 4));
    assert_eq!(region.rectangles(), &[Rect::new(0, 0, 5, 4), Rect::new(120, 125, 8, 3)]);
    let mut region = Region::new((i32::MAX, i32::MAX));
    for _ in 0..40 {
        region.add(Rect::new(i32::MAX - 1, i32::MAX - 1, i32::MAX, i32::MAX));
    }
    assert_eq!(region.rectangles(), &[Rect::new(i32::MAX - 1, i32::MAX - 1, 1, 1)]);
}

#[test]
fn serial_wrap_and_utf8_sanitizing_boundaries() {
    let mut serial = Serial::new(u32::MAX - 1);
    assert_eq!(serial.last(), u32::MAX - 1);
    assert_eq!(serial.next_serial(), u32::MAX);
    assert_eq!(serial.last(), u32::MAX);
    assert_eq!(serial.next_serial(), 0);
    assert_eq!(serial.last(), 0);
    assert_eq!(serial.next_serial(), 1);
    assert_eq!(Serial::default().next_serial(), 1);
    assert_eq!(sanitize_text(b"hi\n\t\0\x7f").unwrap(), "hi\u{fffd}\u{fffd}\u{fffd}\u{fffd}");
    assert_eq!(sanitize_text("a\u{85}b".as_bytes()).unwrap(), "a\u{fffd}b");
    assert_eq!(sanitize_text(&vec![b'x'; 257]).unwrap().len(), 256);
    assert_eq!(sanitize_text("é".repeat(129).as_bytes()).unwrap().len(), 256);
    let prefix = "x".repeat(255);
    assert_eq!(sanitize_text(format!("{prefix}é").as_bytes()).unwrap(), prefix);
    assert_eq!(sanitize_text(format!("{prefix}\n").as_bytes()).unwrap(), prefix);
    let mut invalid = vec![b'x'; 300];
    invalid.push(0xff);
    assert_eq!(sanitize_text(&invalid), Err(InvalidText));
    assert_eq!(sanitize_text(&[0xc0, 0x80]), Err(InvalidText));
    assert_eq!(sanitize_text(b"").unwrap(), "");
}

#[test]
fn text_replaces_bidi_and_zero_width_characters_only_in_named_ranges() {
    // Kills omission of any A11 range and over-broad replacement of neighbours.
    for (first, last) in [(0x200b, 0x200f), (0x202a, 0x202e), (0x2066, 0x2069)] {
        for value in first..=last {
            let c = char::from_u32(value).unwrap();
            assert_eq!(sanitize_text(format!("a{c}b").as_bytes()).unwrap(), "a\u{fffd}b");
        }
        for value in [first - 1, last + 1] {
            let c = char::from_u32(value).unwrap().to_string();
            assert_eq!(sanitize_text(c.as_bytes()).unwrap(), c);
        }
    }
    assert_eq!(sanitize_text("evil\u{202e}gpj.exe\u{200b}".as_bytes()).unwrap(), "evil\u{fffd}gpj.exe\u{fffd}");
}
