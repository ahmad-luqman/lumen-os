use super::*;

fn user(queue: usize) -> User {
    User::new(Limits { max_user_instances: 8, max_user_watches: 32, max_queued_events: queue })
}
fn event(wd: i32, mask: u32, cookie: u32, name: &[u8]) -> Event {
    Event::new(wd, mask, cookie, name).unwrap()
}
fn word(bytes: &[u8], offset: usize) -> u32 {
    u32::from_ne_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

#[test]
fn wd_allocation_and_reuse() {
    let mut i = user(16).create().unwrap();
    assert_eq!(i.add_watch(10, IN_OPEN), Ok(1));
    assert_eq!(i.add_watch(20, IN_OPEN), Ok(2));
    i.remove_watch(1).unwrap();
    assert_eq!(i.add_watch(30, IN_OPEN), Ok(3));
    // Force wrap without billions of allocations; then skip live descriptors 1–3.
    i.last_wd = i32::MAX - 1;
    assert_eq!(i.add_watch(40, IN_OPEN), Ok(i32::MAX));
    assert_eq!(i.add_watch(50, IN_OPEN), Ok(1));
    i.last_wd = i32::MAX;
    assert_eq!(i.add_watch(60, IN_OPEN), Ok(4));
    let mut bytes = [0; 16];
    assert_eq!(i.read(&mut bytes), Ok(16));
    assert_eq!(word(&bytes, 0), 1); // old lifetime's IGNORED survives reuse
    assert_eq!(word(&bytes, 4), IN_IGNORED);
}

#[test]
fn mask_add_create_oneshot() {
    let u = user(16);
    let mut i = u.create().unwrap();
    let flags = IN_ONLYDIR | IN_DONT_FOLLOW | IN_EXCL_UNLINK;
    let wd = i.add_watch(1, IN_OPEN | flags).unwrap();
    assert_eq!(i.add_watch(1, IN_MODIFY | IN_MASK_CREATE), Err(Errno::Exist));
    assert_eq!(i.add_watch(1, IN_MODIFY | IN_MASK_ADD), Ok(wd));
    assert_eq!(i.watch(wd).unwrap().mask, IN_OPEN | IN_MODIFY | flags);
    assert_eq!(i.add_watch(1, IN_ACCESS | IN_ONESHOT), Ok(wd));
    assert_eq!(i.watch(wd).unwrap().mask, IN_ACCESS | IN_ONESHOT);
    assert_eq!(i.deliver(event(wd, IN_OPEN, 0, b"")).delivery, Delivery::Filtered);
    assert!(i.watch(wd).is_some());
    assert_eq!(i.deliver(event(wd, IN_ACCESS | IN_ISDIR, 0, b"")).delivery, Delivery::Queued);
    assert!(i.watch(wd).is_none());
    assert_eq!(u.usage(), (1, 0));
    let mut bytes = [0; 32];
    assert_eq!(i.read(&mut bytes), Ok(32));
    assert_eq!(word(&bytes, 4), IN_ACCESS | IN_ISDIR);
    assert_eq!(word(&bytes, 20), IN_IGNORED);
    assert_eq!(i.deliver(event(wd, IN_ACCESS, 0, b"")).delivery, Delivery::Filtered);
    for mask in [0, 0x1000, IN_OPEN | IN_MASK_ADD | IN_MASK_CREATE] {
        assert_eq!(i.add_watch(2, mask), Err(Errno::Inval));
    }
}

#[test]
fn merge() {
    let mut i = user(32).create().unwrap();
    let a = i.add_watch(1, IN_ALL_EVENTS).unwrap();
    let b = i.add_watch(2, IN_ALL_EVENTS).unwrap();
    assert_eq!(i.deliver(event(a, IN_OPEN, 1, b"a")).delivery, Delivery::Queued);
    // inotify_merge/event_compare excludes cookie, compares wd/mask/name.
    assert_eq!(i.deliver(event(a, IN_OPEN, 2, b"a")).delivery, Delivery::Merged);
    for (wd, mask, name) in [(b, IN_OPEN, b"a"), (b, IN_ACCESS, b"a"), (b, IN_ACCESS, b"b"), (a, IN_OPEN, b"a")] {
        assert_eq!(i.deliver(event(wd, mask, 0, name)).delivery, Delivery::Queued);
    }
    assert_eq!(i.fionread(), 5 * 32);
    let mut bytes = [0; 160];
    i.read(&mut bytes).unwrap();
    assert_eq!(word(&bytes, 8), 1); // merged event retains first cookie
    assert_eq!(i.enqueue(Event::special(a, IN_IGNORED)), Delivery::Queued);
    assert_eq!(i.enqueue(Event::special(a, IN_IGNORED)), Delivery::Queued);
    assert_eq!(i.fionread(), 32);
}

#[test]
fn overflow() {
    assert_eq!(Limits::new(32, 8).max_queued_events, 16384);
    let mut i = user(2).create().unwrap();
    let wd = i.add_watch(1, IN_ALL_EVENTS).unwrap();
    i.deliver(event(wd, IN_OPEN, 0, b""));
    i.deliver(event(wd, IN_ACCESS, 0, b""));
    // fsnotify_add_event checks capacity before merge, even for identical tail.
    assert_eq!(i.deliver(event(wd, IN_ACCESS, 0, b"")).delivery, Delivery::Overflow);
    for _ in 0..10 {
        assert_eq!(i.deliver(event(wd, IN_MODIFY, 0, b"")).delivery, Delivery::Overflow);
    }
    assert_eq!(i.fionread(), 48);
    let mut bytes = [0; 16];
    i.read(&mut bytes).unwrap();
    assert_eq!(i.deliver(event(wd, IN_OPEN, 0, b"")).delivery, Delivery::Overflow);
    i.read(&mut bytes).unwrap();
    // Space below the limit may be filled behind a pending overflow marker.
    assert_eq!(i.deliver(event(wd, IN_OPEN, 0, b"")).delivery, Delivery::Queued);
    i.read(&mut bytes).unwrap();
    assert_eq!(word(&bytes, 0), u32::MAX);
    assert_eq!(word(&bytes, 4), IN_Q_OVERFLOW);
    assert_eq!(word(&bytes, 8), 0);
    assert_eq!(word(&bytes, 12), 0);
    i.deliver(event(wd, IN_ACCESS, 0, b""));
    assert_eq!(i.deliver(event(wd, IN_OPEN, 0, b"")).delivery, Delivery::Overflow);
    assert_eq!(i.fionread(), 48);
    let mut zero = user(0).create().unwrap();
    let wd = zero.add_watch(1, IN_OPEN | IN_ONESHOT).unwrap();
    assert_eq!(zero.deliver(event(wd, IN_OPEN, 0, b"")).delivery, Delivery::Overflow);
    assert!(zero.watch(wd).is_none());
    assert_eq!(zero.fionread(), 16); // IGNORED overflow shares single marker
}

#[test]
fn encoding_padding() {
    for len in [0, 1, 15, 16, 17, 255] {
        let name = alloc::vec![0xff; len];
        let e = event(7, IN_MOVED_FROM | IN_ISDIR, 123, &name);
        let padded = if len == 0 { 0 } else { (len + 1).div_ceil(16) * 16 };
        let mut bytes = alloc::vec![0xab; 16 + padded + 3];
        assert_eq!(e.encode(&mut bytes), Ok(16 + padded));
        assert_eq!(word(&bytes, 0), 7);
        assert_eq!(word(&bytes, 4), IN_MOVED_FROM | IN_ISDIR);
        assert_eq!(word(&bytes, 8), 123);
        assert_eq!(word(&bytes, 12), padded as u32);
        assert_eq!(&bytes[16..16 + len], &name);
        assert!(bytes[16 + len..16 + padded].iter().all(|b| *b == 0));
        assert_eq!(&bytes[16 + padded..], &[0xab; 3]);
    }
    assert_eq!(Event::new(1, IN_OPEN, 0, b"a\0b"), Err(Errno::Inval));
}

#[test]
fn short_read_einval_and_readiness() {
    let mut i = user(10).create().unwrap();
    assert!(!i.readable());
    assert_eq!(i.read(&mut []), Err(Errno::WouldBlock));
    let wd = i.add_watch(1, IN_OPEN).unwrap();
    i.deliver(event(wd, IN_OPEN, 0, b"x"));
    for len in 0..32 {
        let mut bytes = [0xaa; 32];
        assert_eq!(i.read(&mut bytes[..len]), Err(Errno::Inval));
        assert_eq!(bytes, [0xaa; 32]);
        assert_eq!(i.fionread(), 32);
    }
    i.deliver(event(wd, IN_OPEN, 0, b"y"));
    let mut bytes = [0xaa; 63];
    assert_eq!(i.read(&mut bytes), Ok(32));
    assert_eq!(&bytes[32..], &[0xaa; 31]);
    assert!(i.readable());
    assert_eq!(i.fionread(), 32);
    assert_eq!(i.read(&mut bytes), Ok(32));
    assert!(!i.readable());
    assert_eq!(i.fionread(), 0);
}

#[test]
fn move_cookies() {
    let u = user(10);
    let mut source = u.create().unwrap();
    let mut dest = u.create().unwrap();
    let a = source.add_watch(1, IN_MOVE).unwrap();
    let b = dest.add_watch(2, IN_MOVE).unwrap();
    let cookies = Cookies::default();
    let cookie = cookies.next_cookie();
    assert_ne!(cookie, 0);
    assert_ne!(cookies.next_cookie(), cookie);
    source.deliver(event(a, IN_MOVED_FROM, cookie, b"old"));
    dest.deliver(event(b, IN_MOVED_TO, cookie, b"new"));
    let mut bytes = [0; 32];
    source.read(&mut bytes).unwrap();
    assert_eq!(word(&bytes, 4), IN_MOVED_FROM);
    assert_eq!(word(&bytes, 8), cookie);
    dest.read(&mut bytes).unwrap();
    assert_eq!(word(&bytes, 4), IN_MOVED_TO);
    assert_eq!(word(&bytes, 8), cookie);
    cookies.0.store(u32::MAX, Ordering::Relaxed);
    assert_eq!(cookies.next_cookie(), 1);
    assert_eq!(cookies.next_cookie(), 2);
}

#[test]
fn ignored_on_removal() {
    let u = user(10);
    let mut i = u.create().unwrap();
    let wd = i.add_watch(1, IN_OPEN).unwrap();
    i.deliver(event(wd, IN_OPEN, 0, b""));
    assert_eq!(i.remove_watch(wd), Ok(Delivery::Queued));
    assert_eq!(i.remove_watch(wd), Err(Errno::Inval));
    assert_eq!(u.usage(), (1, 0));
    let mut bytes = [0; 32];
    assert_eq!(i.read(&mut bytes), Ok(32));
    assert_eq!(word(&bytes, 4), IN_OPEN);
    assert_eq!(word(&bytes, 16), wd as u32);
    assert_eq!(word(&bytes, 20), IN_IGNORED);
    assert_eq!(word(&bytes, 24), 0);
    assert_eq!(word(&bytes, 28), 0);
}

#[test]
fn shared_user_limits_and_drop() {
    let u = User::new(Limits { max_user_instances: 2, max_user_watches: 1, max_queued_events: 1 });
    let mut a = u.create().unwrap();
    let mut b = u.clone().create().unwrap();
    assert_eq!(u.create::<u32>().unwrap_err(), Errno::TooManyFiles);
    let wd = a.add_watch(1, IN_OPEN).unwrap();
    assert_eq!(a.add_watch(1, IN_MODIFY), Ok(wd));
    assert_eq!(b.add_watch(2, IN_OPEN), Err(Errno::NoSpace));
    a.remove_watch(wd).unwrap();
    b.add_watch(2, IN_OPEN).unwrap();
    drop(b);
    assert_eq!(u.usage(), (1, 0));
    a.add_watch(3, IN_OPEN).unwrap();
    drop(a);
    assert_eq!(u.usage(), (0, 0));
    assert!(u.create::<u32>().is_ok());
    let impossible = User::new(Limits { max_user_instances: 1, max_user_watches: 1, max_queued_events: usize::MAX });
    drop(impossible.create::<u32>().unwrap());
    assert_eq!(impossible.usage(), (0, 0));
}

#[test]
fn concurrent_user_quotas() {
    extern crate std;
    use std::{sync::Barrier, thread};
    let u = User::new(Limits { max_user_instances: 8, max_user_watches: 1, max_queued_events: 0 });
    let barrier = Barrier::new(8);
    thread::scope(|scope| {
        for key in 0..8 {
            let u = &u;
            let barrier = &barrier;
            scope.spawn(move || {
                let mut i = u.create().unwrap();
                barrier.wait();
                let result = i.add_watch(key, IN_OPEN);
                assert!(result.is_ok() || result == Err(Errno::NoSpace));
                barrier.wait();
                assert_eq!(u.usage(), (8, 1));
                assert_eq!(u.create::<u32>().unwrap_err(), Errno::TooManyFiles);
                barrier.wait(); // keep the winning watch alive through all assertions
            });
        }
    });
    assert_eq!(u.usage(), (0, 0));
}

#[test]
fn oneshot_merge_and_implicit_unmount() {
    let mut i = user(10).create().unwrap();
    let wd = i.add_watch(1, IN_OPEN).unwrap();
    i.deliver(event(wd, IN_OPEN, 0, b""));
    i.add_watch(1, IN_OPEN | IN_ONESHOT).unwrap();
    assert_eq!(i.deliver(event(wd, IN_OPEN, 0, b"")).delivery, Delivery::Merged);
    assert!(i.watch(wd).is_none());
    assert_eq!(i.fionread(), 32);
    let mut bytes = [0; 32];
    i.read(&mut bytes).unwrap();
    assert_eq!(word(&bytes, 20), IN_IGNORED);
    let wd = i.add_watch(2, IN_OPEN).unwrap();
    assert_eq!(i.deliver(event(wd, IN_ISDIR, 0, b"")).delivery, Delivery::Filtered);
    assert_eq!(i.deliver(event(wd, IN_UNMOUNT, 0, b"")).delivery, Delivery::Queued);
    i.remove_watch(wd).unwrap();
    i.read(&mut bytes).unwrap();
    assert_eq!(word(&bytes, 4), IN_UNMOUNT);
    assert_eq!(word(&bytes, 20), IN_IGNORED);
}

#[test]
fn linux_mask_validation_and_metadata() {
    let mut i = user(16).create().unwrap();
    for mask in [IN_ONESHOT, IN_ONLYDIR, IN_ISDIR] {
        assert_eq!(check_mask(mask), Ok(mask));
        let wd = i.add_watch(mask, mask).unwrap();
        assert_eq!(i.watch(wd).unwrap().mask, mask & STORED_BITS);
        assert_eq!(i.wd_of(&mask), Some(wd));
    }
    assert_eq!(i.wd_of(&0), None);
    for mask in [IN_DELETE_SELF, IN_MOVE_SELF] {
        let e = event(1, mask | IN_ISDIR, 0, b"");
        assert_eq!(e.mask, mask);
    }
    for bit in 0..32 {
        let mask = 1 << bit;
        if mask & (IN_ALL_EVENTS | IN_UNMOUNT | IN_ISDIR) == 0 {
            assert_eq!(Event::new(1, mask, 0, b""), Err(Errno::Inval));
            assert_eq!(Event::new(1, IN_OPEN | mask, 0, b""), Err(Errno::Inval));
        } else {
            assert!(Event::new(1, mask, 0, b"").is_ok());
        }
    }
}

#[test]
fn invalid_masks_leave_watches_unchanged() {
    let u = user(16);
    let mut i = u.create().unwrap();
    let original = IN_ACCESS | IN_ONLYDIR;
    let wd = i.add_watch(1, original).unwrap();
    for mask in [
        0,
        0x1000,
        IN_OPEN | 0x1000,
        IN_OPEN | 0x1000 | IN_MASK_ADD,
        IN_OPEN | 0x1000 | IN_MASK_CREATE,
        IN_MASK_ADD | IN_MASK_CREATE,
        IN_OPEN | IN_MASK_ADD | IN_MASK_CREATE,
    ] {
        assert_eq!(check_mask(mask), Err(Errno::Inval));
        assert_eq!(i.add_watch(1, mask), Err(Errno::Inval));
        assert_eq!(i.watch(wd).unwrap().mask, original);
        assert_eq!(i.wd_of(&1), Some(wd));
        assert_eq!(i.add_watch(2, mask), Err(Errno::Inval));
        assert_eq!(i.wd_of(&2), None);
        assert_eq!(u.usage(), (1, 1));
    }
    assert_eq!(i.add_watch(2, IN_OPEN), Ok(wd + 1));
}

#[test]
fn adapter_overflow_and_removal_report() {
    let mut i = user(2).create().unwrap();
    let wd = i.add_watch(1, IN_OPEN | IN_ONESHOT).unwrap();
    assert_eq!(i.queue_overflow(), Delivery::Overflow);
    assert_eq!(i.queue_overflow(), Delivery::Overflow);
    assert_eq!(i.fionread(), EVENT_SIZE);
    assert_eq!(i.wd_of(&1), Some(wd));
    let result = i.deliver(event(wd, IN_OPEN, 0, b""));
    assert_eq!(result.delivery, Delivery::Queued);
    assert_eq!(result.removed, Some((wd, Delivery::Overflow)));
    assert_eq!(i.wd_of(&1), None);
}

#[test]
fn name_length_bound() {
    let edge = u32::MAX as usize - 2 * EVENT_SIZE;
    assert!(valid_name_len(0));
    assert!(valid_name_len(edge));
    assert!(!valid_name_len(edge + 1));
    assert!(!valid_name_len(usize::MAX));
    assert_eq!((edge + 1).next_multiple_of(EVENT_SIZE), edge + 1);
}

#[test]
fn errno_values() {
    for (error, code, literal) in [
        (Errno::Inval, errno::EINVAL, 22),
        (Errno::Exist, errno::EEXIST, 17),
        (Errno::NoSpace, errno::ENOSPC, 28),
        (Errno::TooManyFiles, errno::EMFILE, 24),
        (Errno::NoMem, errno::ENOMEM, 12),
        (Errno::WouldBlock, errno::EAGAIN, 11),
    ] {
        assert_eq!(error.to_errno(), code);
        assert_eq!(error.to_errno(), literal);
    }
}

#[test]
fn sequential_exact_quotas() {
    let u = User::new(Limits { max_user_instances: 3, max_user_watches: 6, max_queued_events: 0 });
    let mut instances = Vec::new();
    for n in 0..3 {
        let mut i = u.create().unwrap();
        for key in 0..2 {
            i.add_watch(key, IN_OPEN).unwrap();
        }
        instances.push(i);
        assert_eq!(u.usage(), (n + 1, (n + 1) * 2));
    }
    assert_eq!(u.create::<u32>().unwrap_err(), Errno::TooManyFiles);
    assert_eq!(instances[0].add_watch(3, IN_OPEN), Err(Errno::NoSpace));
    drop(instances);
    assert_eq!(u.usage(), (0, 0));
}

#[test]
fn dynamic_limits_and_clear_watches() {
    let u = User::new(Limits { max_user_instances: 1, max_user_watches: 1, max_queued_events: 2 });
    let mut a = u.create::<u64>().unwrap();
    assert_eq!(u.create::<u64>().unwrap_err(), Errno::TooManyFiles);
    u.set_max_user_instances(2);
    u.set_max_queued_events(1);
    let mut b = u.create::<u64>().unwrap();
    assert_eq!(u.limits().max_user_instances, 2);
    assert_eq!(u.limits().max_queued_events, 1);

    let wd_a = a.add_watch(10, IN_OPEN).unwrap();
    assert_eq!(b.add_watch(20, IN_OPEN), Err(Errno::NoSpace));
    u.set_max_user_watches(2);
    let wd_b = b.add_watch(20, IN_OPEN).unwrap();
    assert_eq!(u.usage(), (2, 2));

    // `a` kept its creation-time queue limit of 2; `b` captured the updated limit of 1.
    assert_eq!(a.deliver(event(wd_a, IN_OPEN, 0, b"1")).delivery, Delivery::Queued);
    assert_eq!(a.deliver(event(wd_a, IN_OPEN, 0, b"2")).delivery, Delivery::Queued);
    assert_eq!(a.deliver(event(wd_a, IN_OPEN, 0, b"3")).delivery, Delivery::Overflow);

    assert_eq!(b.deliver(event(wd_b, IN_OPEN, 0, b"1")).delivery, Delivery::Queued);
    assert_eq!(b.deliver(event(wd_b, IN_OPEN, 0, b"2")).delivery, Delivery::Overflow);

    let cleared = a.clear_watches();
    assert_eq!(cleared.len(), 1);
    assert_eq!((cleared[0].key, cleared[0].wd), (10, wd_a));
    assert_eq!(a.watch(wd_a).map(|w| w.key), None);
    assert_eq!(a.wd_of(&10), None);
    assert_eq!(u.usage(), (2, 1));
    // Dropping `a` after `clear_watches` does not underflow watch count.
    drop(a);
    assert_eq!(u.usage(), (1, 1));
    drop(b);
    assert_eq!(u.usage(), (0, 0));
}

#[test]
fn indexed_watches_scale_and_swap_remove_stay_consistent() {
    let u = User::new(Limits { max_user_instances: 2, max_user_watches: 20_000, max_queued_events: 16 });
    let mut i = u.create::<u64>().unwrap();
    for k in 0..4_000u64 {
        let wd = i.add_watch(k, IN_OPEN | IN_MODIFY).unwrap();
        assert_eq!(wd, (k + 1) as i32);
    }
    // Remove every even watch (forcing swap_remove index rewrites) and verify all remaining maps.
    for k in (0..4_000u64).step_by(2) {
        let wd = i.wd_of(&k).unwrap();
        let _ = i.remove_watch(wd).unwrap();
        assert_eq!(i.wd_of(&k), None);
        assert!(i.watch(wd).is_none());
    }
    for k in (1..4_000u64).step_by(2) {
        let wd = i.wd_of(&k).unwrap();
        let w = i.watch(wd).unwrap();
        assert_eq!(w.key, k);
        assert_eq!(w.wd, wd);
        assert_eq!(i.add_watch(k, IN_ATTRIB | IN_MASK_ADD), Ok(wd));
        assert_eq!(i.watch(wd).unwrap().mask, IN_OPEN | IN_MODIFY | IN_ATTRIB);
    }
    let taken = i.clear_watches();
    assert_eq!(taken.len(), 2_000);
    assert_eq!(u.usage(), (1, 0));
}

#[test]
fn read_one_pops_single_event_and_leaves_rest_queued() {
    let mut i = user(8).create::<u64>().unwrap();
    let wd = i.add_watch(1, IN_OPEN | IN_MODIFY | IN_ATTRIB).unwrap();
    assert_eq!(i.peek_len(), None);
    assert_eq!(i.read_one(&mut [0; 32]), Err(Errno::WouldBlock));

    i.deliver(event(wd, IN_OPEN, 0, b"a"));
    i.deliver(event(wd, IN_MODIFY, 0, b""));
    i.deliver(event(wd, IN_ATTRIB, 0, b""));
    assert_eq!(i.peek_len(), Some(32));
    assert_eq!(i.read_one(&mut [0; 16]), Err(Errno::Inval));
    assert_eq!(i.peek_len(), Some(32)); // not popped on EINVAL

    let mut buf = [0u8; 64];
    assert_eq!(i.read_one(&mut buf), Ok(32));
    assert_eq!(word(&buf, 4), IN_OPEN);
    assert_eq!(i.peek_len(), Some(16));
    assert_eq!(i.read_one(&mut buf), Ok(16));
    assert_eq!(word(&buf, 4), IN_MODIFY);
    assert_eq!(i.read_one(&mut buf), Ok(16));
    assert_eq!(word(&buf, 4), IN_ATTRIB);
    assert_eq!(i.read_one(&mut buf), Err(Errno::WouldBlock));
}
