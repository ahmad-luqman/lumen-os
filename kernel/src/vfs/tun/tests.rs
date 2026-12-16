//! Syscall tests run on the global stack with its worker parked.
use super::*;
use crate::{
    kassert, kassert_eq,
    ktest::TestResult,
    linux::{
        general::*,
        process::{IoFile, KTEST_USER_VA as BASE},
        signal::raise_for_test,
    },
    net::sock::ktest_support::{neg, syscall},
};
use lumen_signal::Signal;
pub(crate) const BUF: u64 = BASE + 4096;
const ARRAY: u64 = BASE + 8192;
const BAD: u64 = BASE + process::KTEST_USER_LEN;
const EVENT: u64 = BASE + 128;
const POLL: u64 = BASE + 256;
// The outer QEMU watchdog bounds a missing effect even on a stalled host.
pub(crate) fn wait_for(mut confirmed: impl FnMut() -> bool) {
    while !confirmed() {
        crate::time::sleep(1_000_000);
    }
}

pub(crate) fn put(addr: u64, data: &[u8]) {
    copy_to_user(addr, data).unwrap();
}
fn bytes<const N: usize>(addr: u64) -> [u8; N] {
    let mut b = [0; N];
    copy_from_user(&mut b, addr).unwrap();
    b
}
pub(crate) fn call(n: u32, fd: u64, a: u64, b: u64) -> u64 {
    syscall(n, [fd, a, b, 0, 0, 0])
}
pub(crate) fn open(nonblock: bool) -> u64 {
    put(BASE, b"/dev/net/tun\0");
    call(__NR_open, BASE, u64::from(O_RDWR | if nonblock { O_NONBLOCK } else { 0 }), 0)
}
pub(crate) fn close(fd: u64) {
    assert_eq!(call(__NR_close, fd, 0, 0), 0);
}
pub(crate) fn ioctl(fd: u64, cmd: u32, arg: u64) -> u64 {
    call(__NR_ioctl, fd, cmd.into(), arg)
}
pub(crate) fn attach(fd: u64) -> u64 {
    put(BASE, &ifreq(None));
    ioctl(fd, TUNSETIFF, BASE)
}
pub(crate) fn file(fd: u64) -> IoFile {
    process::current_io_file(fd as i32).unwrap()
}
pub(crate) fn q<R>(fd: u64, f: impl FnOnce(&mut Tap) -> R) -> R {
    tap::queues(file(fd).tun().unwrap(), f).unwrap()
}
pub(crate) fn queue(fd: u64, byte: u8, n: usize) {
    q(fd, |q| q.transmit(n, |b| b.fill(byte))).unwrap();
    file(fd).tun().unwrap().head.notify(READ);
}
fn take(fd: u64) -> [u8; 64] {
    let mut b = [0; ETH_FRAME_MAX];
    assert_eq!(q(fd, |q| q.receive(&mut b)), Some(64));
    file(fd).tun().unwrap().head.notify(WRITE);
    b[..64].try_into().unwrap()
}
fn full(fd: u64) {
    for i in 0..SLOTS {
        q(fd, |q| q.inject(&[i as u8; 64])).unwrap();
    }
}
fn iov(i: u64, addr: u64, n: u64) {
    put(ARRAY + i * 16, &addr.to_ne_bytes());
    put(ARRAY + i * 16 + 8, &n.to_ne_bytes());
}
fn poll(fd: u64, timeout: u64) -> u64 {
    put(POLL, &((fd & 0xffffffff) | 0x145 << 32).to_ne_bytes());
    call(__NR_poll, POLL, 1, timeout)
}
fn mask(fd: u64) -> PollMask {
    assert_eq!(poll(fd, 0), 1);
    PollMask::from_bits(u16::from_ne_bytes(bytes(POLL + 6)))
}
fn watch(fd: u64, events: PollMask) -> u64 {
    let ep = call(__NR_epoll_create1, 0, 0, 0);
    put(EVENT, &crate::linux::epoll::encode_event(u32::from(events.bits()) | lumen_epoll::EPOLLET, 97));
    assert_eq!(syscall(__NR_epoll_ctl, [ep, 1, fd, EVENT, 0, 0]), 0);
    ep
}
fn wait(ep: u64, timeout: u64) -> u64 {
    syscall(__NR_epoll_wait, [ep, EVENT, 1, timeout, 0, 0])
}
fn event() -> (u32, u64) {
    crate::linux::epoll::decode_event(&bytes(EVENT))
}
pub fn run(f: impl FnOnce(u64) -> TestResult + Send + 'static) -> TestResult {
    process::in_test_process(move |_| {
        let _pause = stack::PausedWorker::new();
        let fd = open(true);
        kassert!(fd < 1024);
        let r = f(fd);
        close(fd);
        r
    })?
}

fn direction_wakes() -> TestResult {
    process::in_test_process(|_| {
        let paused = stack::PausedWorker::new();
        let fd = open(true);
        kassert_eq!(attach(fd), 0);
        let out = watch(fd, WRITE);
        let input = watch(fd, READ);
        kassert_eq!(wait(out, 0), 1);
        let _clock = stack::FrozenClock::new();
        paused.poll_once(); // DISCOVER arrives with RX space unchanged.
        kassert_eq!(q(fd, |q| q.depths()), (0, 1));
        kassert_eq!(wait(input, 0), 1);
        kassert_eq!(event(), (u32::from(READ.bits()), 97));
        kassert_eq!(wait(out, 0), 0);
        full(fd);
        paused.poll_once(); // Free RX slots while the same DISCOVER remains readable.
        kassert_eq!(q(fd, |q| q.depths()), (0, 1));
        kassert_eq!(wait(out, 0), 1);
        kassert_eq!(event(), (u32::from(WRITE.bits()), 97));
        kassert_eq!(wait(input, 0), 0);
        close(input);
        close(out);
        close(fd);
        Ok(())
    })?
}

fn positional_io() -> TestResult {
    run(|fd| {
        kassert_eq!(call(__NR_lseek, fd, 0, 0), neg(errno::ESPIPE));
        kassert_eq!(attach(fd), 0);
        kassert_eq!(call(__NR_lseek, fd, 0, 0), neg(errno::ESPIPE));
        iov(0, BUF, 7);
        iov(1, BUF + 7, 57);
        for (read, write, ptr, count) in [
            (__NR_pread64, __NR_pwrite64, BUF, 64),
            (__NR_preadv, __NR_pwritev, ARRAY, 2),
            (__NR_preadv2, __NR_pwritev2, ARRAY, 2),
        ] {
            queue(fd, 81, 64);
            put(BUF, &[0; 64]);
            for n in [read, write] {
                kassert_eq!(syscall(n, [fd, ptr, count, i64::MAX as u64, 0, 0]), neg(errno::EINVAL));
            }
            kassert_eq!(syscall(read, [fd, ptr, count, 93, 0, 0]), 64);
            kassert_eq!(bytes::<64>(BUF), [81; 64]);
            put(BUF, &[32; 64]);
            kassert_eq!(syscall(write, [fd, ptr, count, 37, 0, 0]), 64);
            kassert_eq!(take(fd), [32; 64]);
            kassert_eq!(q(fd, |q| q.depths()), (0, 0));
        }
        for n in [__NR_pread64, __NR_pwrite64, __NR_preadv, __NR_pwritev] {
            kassert_eq!(syscall(n, [fd, BUF, 1, u64::MAX, 0, 0]), neg(errno::EINVAL));
        }
        Ok(())
    })
}

pub(super) fn io_and_poll() -> TestResult {
    positional_io()?;
    direction_wakes()?;
    run(|fd| {
        kassert_eq!(mask(fd), PollMask::ERR);
        kassert_eq!(ioctl(fd, 0xffee, 0), neg(errno::ENOTTY));
        for cmd in [TUNGETIFF, TUNSETOFFLOAD, SIOCGIFHWADDR, SIOCSIFHWADDR] {
            kassert_eq!(ioctl(fd, cmd, 0), neg(errno::EBADFD));
        }
        for n in [__NR_read, __NR_write] {
            kassert_eq!(call(n, fd, BUF, 64), neg(errno::EBADFD));
        }
        kassert_eq!(ioctl(fd, TUNSETIFF, BAD), neg(errno::EFAULT));
        for (name, flags) in [(b"tun0", FLAGS), (b"eth0", 1), (b"eth0", FLAGS | 0x4000), (b"eth0", FLAGS | 0x100)] {
            let mut req = ifreq(None);
            req[..4].copy_from_slice(name);
            req[16..18].copy_from_slice(&flags.to_ne_bytes());
            put(BASE, &req);
            kassert_eq!(ioctl(fd, TUNSETIFF, BASE), neg(errno::EINVAL));
        }
        let space = process::current_process().address_space().unwrap();
        put(BASE, &ifreq(None));
        space.mprotect(BASE, 4096, lumen_vm::Prot::READ).map_err(|_| "read-only")?;
        kassert_eq!(ioctl(fd, TUNSETIFF, BASE), neg(errno::EFAULT));
        space.mprotect(BASE, 4096, lumen_vm::Prot::READ | lumen_vm::Prot::WRITE).map_err(|_| "writable")?;
        for attached in [false, true] {
            if attached {
                let mut req = ifreq(None);
                req[..16].fill(0);
                put(BASE, &req);
                kassert_eq!(ioctl(fd, TUNSETIFF, BASE), 0);
                kassert_eq!(bytes::<40>(BASE), ifreq(None));
                queue(fd, 1, 64);
            }
            iov(0, u64::MAX, 0);
            for n in [__NR_read, __NR_write, __NR_readv, __NR_writev] {
                kassert_eq!(call(n, fd, 0, 0), 0);
            }
            for n in [__NR_readv, __NR_writev] {
                kassert_eq!(call(n, fd, ARRAY, 1), 0);
            }
        }
        kassert_eq!(call(__NR_read, fd, BUF, 64), 64);
        kassert_eq!(attach(fd), neg(errno::EEXIST));
        put(BASE, &[0; 40]);
        kassert_eq!(ioctl(fd, TUNSETIFF, BASE), neg(errno::EEXIST));
        kassert_eq!(ioctl(fd, TUNSETOFFLOAD, 0), 0);
        kassert_eq!(ioctl(fd, TUNSETOFFLOAD, 1), neg(errno::EINVAL));
        kassert_eq!(ioctl(fd, TUNGETIFF, BAD), neg(errno::EFAULT));
        kassert_eq!(ioctl(fd, SIOCSIFHWADDR, BASE), neg(errno::EINVAL));
        for mac in [[0; 6], [1; 6]] {
            put(BASE, &ifreq(Some(mac)));
            kassert_eq!(ioctl(fd, SIOCSIFHWADDR, BASE), neg(errno::EADDRNOTAVAIL));
        }
        kassert_eq!(call(__NR_read, fd, BUF, 1), neg(errno::EAGAIN));
        kassert_eq!(call(__NR_write, fd, BAD, 64), neg(errno::EFAULT));
        kassert_eq!(call(__NR_write, fd, BUF, 13), neg(errno::EINVAL));
        kassert_eq!(mask(fd), WRITE);
        let normal = watch(fd, PollMask::WRNORM);
        kassert_eq!(wait(normal, 0), 1);
        kassert_eq!(event(), (u32::from(PollMask::WRNORM.bits()), 97));
        close(normal);
        let normal = watch(fd, PollMask::RDNORM);
        let out = watch(fd, WRITE);
        kassert_eq!(wait(out, 0), 1);
        kassert_eq!(event(), (u32::from(WRITE.bits()), 97));
        let input = watch(fd, READ);
        full(fd);
        kassert_eq!(poll(fd, 0), 0);
        kassert_eq!(call(__NR_write, fd, BUF, 64), neg(errno::EAGAIN));
        queue(fd, 42, 64);
        kassert_eq!(wait(normal, 0), 1);
        kassert_eq!(event(), (u32::from(PollMask::RDNORM.bits()), 97));
        close(normal);
        kassert_eq!(mask(fd), READ);
        kassert_eq!(wait(input, 0), 1);
        kassert_eq!(event(), (u32::from(READ.bits()), 97));
        kassert_eq!(take(fd), [0; 64]);
        kassert_eq!(mask(fd), READ | WRITE);
        kassert_eq!(wait(input, 0), 0);
        kassert_eq!(wait(out, 0), 1);
        queue(fd, 43, 64);
        kassert_eq!(wait(out, 0), 0);
        close(out);
        close(input);
        for _ in 1..SLOTS {
            take(fd);
        }
        for _ in 0..2 {
            kassert_eq!(call(__NR_read, fd, BUF, 64), 64);
        }
        for vector in [false, true] {
            queue(fd, 11, 1514);
            queue(fd, 12, 73);
            iov(0, BUF, 8);
            iov(1, BUF + 8, 56);
            let n = if vector { call(__NR_readv, fd, ARRAY, 2) } else { call(__NR_read, fd, BUF, 64) };
            kassert_eq!(n, 64);
            kassert_eq!(bytes::<64>(BUF), [11; 64]);
            kassert_eq!(call(__NR_read, fd, BUF, 128), 73);
            kassert_eq!(bytes::<73>(BUF), [12; 73]);
        }
        space.map_eager_with_bytes(BAD, 65536, lumen_vm::Prot::READ, &[]).map_err(|_| "large payload")?;
        let before = q(fd, |q| q.counters.rx_drops);
        for n in [65536, 65537] {
            iov(0, BAD, 32768);
            iov(1, BAD, n - 32768);
            let expected = if n == 65536 { n } else { neg(errno::EINVAL) };
            kassert_eq!(call(__NR_write, fd, BAD, n), expected);
            kassert_eq!(call(__NR_writev, fd, ARRAY, 2), expected);
        }
        iov(1, BAD + 65536, 32);
        kassert_eq!(call(__NR_writev, fd, ARRAY, 2), neg(errno::EFAULT));
        let interrupted = process::spawn_test_thread(move |_| {
            raise_for_test(&sched::current().unwrap(), Signal::USR1);
            call(__NR_write, fd, BAD, 65536)
        })?;
        kassert_eq!(interrupted.join()?, neg(errno::EINTR));
        kassert_eq!(q(fd, |q| (q.depths(), q.counters.rx_drops)), ((0, 0), before + 2));
        Ok(())
    })
}

pub(super) fn readv_faults() -> TestResult {
    run(|fd| {
        kassert_eq!(attach(fd), 0);
        for first in [true, false] {
            queue(fd, 5, 1514);
            queue(fd, 6, 42);
            let before = q(fd, |q| q.counters);
            iov(0, BUF, 64);
            iov(1, u64::MAX, 64);
            for ptr in [BAD, ARRAY] {
                kassert_eq!(call(__NR_readv, fd, ptr, 2), neg(errno::EFAULT));
            }
            kassert_eq!(q(fd, |q| (q.depths(), q.counters)), ((0, 2), before));
            put(BUF, &[99; 64]);
            iov(0, if first { BAD } else { BUF }, 64);
            iov(1, if first { BUF } else { BAD }, 64);
            kassert_eq!(call(__NR_readv, fd, ARRAY, 2), 128);
            kassert_eq!(bytes::<64>(BUF), [if first { 99 } else { 5 }; 64]);
            kassert_eq!(q(fd, |q| q.counters.tx_drops), before.tx_drops + 1);
            kassert_eq!(call(__NR_read, fd, BUF, 128), 42);
            kassert_eq!(bytes::<42>(BUF), [6; 42]);
        }
        // Interleave last close and reattach at the dequeue/scatter boundary.
        queue(fd, 9, 64);
        let drops = q(fd, |q| q.counters.tx_drops);
        let mut frame = [0; 64];
        kassert_eq!(q(fd, |q| q.read(&mut frame)), Some(64));
        close(fd);
        kassert_eq!(open(true), fd);
        kassert_eq!(attach(fd), 0);
        let span = [BAD, 64].map(u64::to_ne_bytes);
        kassert_eq!(File::scatter(span.as_flattened(), &frame), 64);
        kassert_eq!(q(fd, |q| q.counters.tx_drops), drops + 1);
        Ok(())
    })
}
pub(super) fn vectored_no_alloc() -> TestResult {
    run(|fd| {
        use crate::mm::heap;
        kassert_eq!(attach(fd), 0);
        process::current_process()
            .address_space()
            .unwrap()
            .map_eager_with_bytes(BAD, 8192, lumen_vm::Prot::READ | lumen_vm::Prot::WRITE, &[])
            .map_err(|_| "iov")?;
        iov(0, BUF, isize::MAX as u64);
        iov(1, BUF, 1);
        for n in [__NR_readv, __NR_writev] {
            for count in [2, 1025] {
                kassert_eq!(call(n, fd, ARRAY, count), neg(errno::EINVAL));
            }
        }
        for i in 0..1024 {
            iov(i, BUF + i, 1);
        }
        for i in 1..=34 {
            queue(fd, i, 1024);
            heap::refuse_after(1000);
            let r = call(__NR_readv, fd, ARRAY, 1024);
            let w = call(__NR_writev, fd, ARRAY, 1024);
            let allocated = 1000 - heap::allocation_allowance();
            heap::refuse_after(usize::MAX);
            kassert_eq!((r, w, allocated), (1024, 1024, 0));
            let mut frame = [0; ETH_FRAME_MAX];
            kassert_eq!(q(fd, |q| q.receive(&mut frame)), Some(1024));
            kassert!(frame[..1024] == [i; 1024]);
        }
        Ok(())
    })
}

pub(super) fn blocking_io() -> TestResult {
    run(|fd| {
        kassert_eq!(attach(fd), 0);
        file(fd).set_nonblock(false).unwrap();
        for interrupt in [false, true] {
            let reader = process::spawn_test_thread(move |_| call(__NR_read, fd, BUF, 64))?;
            wait_for(|| reader.blocked());
            if interrupt {
                raise_for_test(reader.thread(), Signal::USR1);
            } else {
                queue(fd, 77, 64);
            }
            wait_for(|| reader.finished());
            kassert_eq!(reader.join()?, if interrupt { neg(errno::EINTR) } else { 64 });
            kassert_eq!(bytes::<64>(BUF), [77; 64]);
        }
        full(fd);
        for interrupt in [true, false] {
            let writer = process::spawn_test_thread(move |_| call(__NR_write, fd, BUF, 64))?;
            wait_for(|| writer.blocked());
            if interrupt {
                raise_for_test(writer.thread(), Signal::USR1);
            } else {
                kassert_eq!(take(fd), [0; 64]);
            }
            wait_for(|| writer.finished());
            kassert_eq!(writer.join()?, if interrupt { neg(errno::EINTR) } else { 64 });
            kassert_eq!(q(fd, |q| q.depths()), (SLOTS, 0));
        }
        for i in 1..SLOTS {
            kassert_eq!(take(fd), [i as u8; 64]);
        }
        kassert_eq!(take(fd), [77; 64]);
        Ok(())
    })
}

pub(super) fn waiters(last: bool) -> TestResult {
    if last {
        duplicate_terminal(false)?;
        duplicate_terminal(true)?;
    } else {
        sandbox_only()?;
        denial_fairness()?;
        partial_denial_copy()?;
        denied_rearm_and_nesting()?;
        nested_shared_delivery()?;
        nested_oneshot()?;
    }
    for change_ns in [true, false] {
        process::in_test_process(move |_| {
            let _pause = stack::PausedWorker::new();
            let fd = open(false);
            kassert_eq!(attach(fd), 0);
            let held = file(fd);
            full(fd);
            let ep = watch(fd, READ);
            let poller = process::spawn_test_thread(move |_| poll(fd, u64::MAX))?;
            let waiter = process::spawn_test_thread(move |_| wait(ep, u64::MAX))?;
            let reader = process::spawn_test_thread(move |_| call(__NR_read, fd, BUF, 64))?;
            let writer = process::spawn_test_thread(move |_| call(__NR_write, fd, BUF, 64))?;
            wait_for(|| {
                reader.blocked()
                    && writer.blocked()
                    && poller.blocked()
                    && waiter.blocked()
                    && held.tun().unwrap().head.subscriber_count() == 4
            });
            let p = process::current_process();
            if last {
                let old = file(fd);
                let epoll = file(ep).epoll().unwrap().clone();
                let adding = held.tun().unwrap().adding.lock();
                let racing =
                    process::spawn_test_thread(move |_| epoll.ctl_add(&old, old.pollable().unwrap(), 999, 1, 11))?;
                wait_for(|| racing.blocked());
                drop(adding);
                close(fd);
                kassert!(matches!(racing.join()?, Ok(()) | Err(errno::EBADFD)));
                let new = open(true);
                kassert_eq!(new, fd);
                kassert_eq!(attach(fd), 0);
                kassert_eq!(q(fd, |q| q.depths()), (0, 0));
                kassert_eq!(tap::queues(held.tun().unwrap(), |_| ()), Err(errno::EBADFD));
            } else if change_ns {
                p.install_net_namespace(crate::net::namespace::NetNs::new(0, None).map_err(|_| "private net")?);
            } else {
                p.update_creds(|c| {
                    let caps = c.caps();
                    c.capset(caps.effective & !(1 << lumen_cred::CAP_NET_ADMIN), caps.permitted, caps.inheritable)
                        .map(|c| (c, ()))
                        .map_err(|_| errno::EPERM)
                })
                .map_err(|_| "capset")?;
            }
            wait_for(|| reader.finished() && writer.finished() && poller.finished() && waiter.finished());
            let error = neg(if last { errno::EBADFD } else { errno::EPERM });
            kassert_eq!(reader.join()?, error);
            kassert_eq!(writer.join()?, error);
            kassert_eq!(poller.join()?, 1);
            kassert_eq!(waiter.join()?, 1);
            let expected = if last { PollMask::ERR | PollMask::HUP } else { PollMask::ERR };
            kassert_eq!(u16::from_ne_bytes(bytes(POLL + 6)), expected.bits());
            kassert_eq!(event(), (u32::from(expected.bits()), 97));
            if last {
                kassert_eq!(held.tun().unwrap().head.subscriber_count(), 0);
                queue(fd, 1, 64);
                kassert_eq!(wait(ep, 0), 0);
            }
            if !last && change_ns {
                let denied = p.net_namespace();
                kassert_eq!(wait(ep, 0), 0);
                p.install_net_namespace(crate::net::namespace::NetNs::initial());
                queue(fd, 1, 64);
                p.install_net_namespace(denied);
                kassert_eq!(wait(ep, 0), 1);
                kassert_eq!(event(), (u32::from(PollMask::ERR.bits()), 97));
                let t = process::spawn_test_thread(move |_| wait(ep, u64::MAX))?;
                wait_for(|| t.blocked());
                p.install_net_namespace(crate::net::namespace::NetNs::initial());
                wait_for(|| t.finished());
                kassert_eq!(t.join()?, 1);
                kassert_eq!(event(), (u32::from(READ.bits()), 97));
            }
            close(ep);
            close(fd);
            Ok(())
        })??;
        if last {
            break;
        }
    }
    Ok(())
}

fn ctl(ep: u64, op: u64, fd: u64, events: u32, data: u64) {
    put(EVENT + 64, &crate::linux::epoll::encode_event(events, data));
    assert_eq!(syscall(__NR_epoll_ctl, [ep, op, fd, EVENT + 64, 0, 0]), 0);
}

fn wait_two(ep: u64, timeout: u64) -> u64 {
    syscall(__NR_epoll_wait, [ep, EVENT, 2, timeout, 0, 0])
}

fn pair() -> [(u32, u64); 2] {
    let mut events = [event(), crate::linux::epoll::decode_event(&bytes(EVENT + 12))];
    events.sort_unstable_by_key(|e| e.1);
    events
}

fn sandbox_only() -> TestResult {
    run(|fd| {
        kassert_eq!(attach(fd), 0);
        queue(fd, 33, 64);
        kassert_eq!(call(__NR_write, fd, BUF, 64), 64);
        let ep = watch(fd, READ | WRITE);
        let p = process::current_process();
        kassert!(allowed(&p));
        let flags = call(__NR_fcntl, fd, F_GETFL.into(), 0);
        let before = q(fd, |q| (q.depths(), q.counters));
        iov(0, BUF, 64);
        p.sandboxed.store(true, Ordering::Release);
        for n in [__NR_read, __NR_write, __NR_pread64, __NR_pwrite64] {
            kassert_eq!(call(n, fd, BUF, 64), neg(errno::EPERM));
        }
        for n in [__NR_readv, __NR_writev, __NR_preadv, __NR_pwritev] {
            kassert_eq!(call(n, fd, ARRAY, 1), neg(errno::EPERM));
        }
        put(BASE, &[0; 40]);
        for cmd in [TUNSETIFF, TUNGETIFF, TUNSETOFFLOAD, SIOCGIFHWADDR, SIOCSIFHWADDR, crate::linux::ioctl::FIONBIO] {
            kassert_eq!(ioctl(fd, cmd, BASE), neg(errno::EPERM));
        }
        kassert_eq!(call(__NR_fcntl, fd, F_SETFL.into(), 0), neg(errno::EPERM));
        kassert_eq!(mask(fd), PollMask::ERR);
        kassert_eq!(wait(ep, 0), 1);
        kassert_eq!(event(), (lumen_epoll::EPOLLERR, 97));
        p.sandboxed.store(false, Ordering::Release);
        kassert_eq!(call(__NR_fcntl, fd, F_GETFL.into(), 0), flags);
        kassert_eq!(q(fd, |q| (q.depths(), q.counters)), before);
        // Delivery must use the already-authorized readiness path. A second
        // File::poll here could turn a concurrent revocation into a shared ERR.
        let held = file(fd);
        let checks = &held.tun().unwrap().poll_checks;
        let count = checks.load(Ordering::Relaxed);
        kassert_eq!(wait(ep, 0), 1);
        kassert_eq!(checks.load(Ordering::Relaxed), count);
        kassert_eq!(event(), (u32::from((READ | WRITE).bits()), 97));
        kassert_eq!(wait(ep, 0), 0);
        kassert_eq!(call(__NR_read, fd, BUF, 64), 64);
        kassert_eq!(bytes::<64>(BUF), [33; 64]);
        close(ep);
        Ok(())
    })
}

fn partial_denial_copy() -> TestResult {
    run(|fd| {
        kassert_eq!(attach(fd), 0);
        let dup = call(__NR_dup, fd, 0, 0);
        let ep = call(__NR_epoll_create1, 0, 0, 0);
        ctl(ep, 1, fd, lumen_epoll::EPOLLIN, 1);
        ctl(ep, 1, dup, lumen_epoll::EPOLLIN, 2);
        let p = process::current_process();
        p.sandboxed.store(true, Ordering::Release);
        // Only the first packed event fits before the unmapped page.
        kassert_eq!(syscall(__NR_epoll_wait, [ep, BAD - 12, 2, 0, 0, 0]), 1);
        kassert_eq!(u64::from_ne_bytes(bytes(BAD - 8)), 1);
        kassert_eq!(wait(ep, 0), 1);
        kassert_eq!(event(), (lumen_epoll::EPOLLERR, 2));
        p.sandboxed.store(false, Ordering::Release);
        close(ep);
        close(dup);
        Ok(())
    })
}

fn denial_fairness() -> TestResult {
    run(|fd| {
        kassert_eq!(attach(fd), 0);
        let ep = call(__NR_epoll_create1, 0, 0, 0);
        kassert_eq!(call(__NR_pipe2, BUF, 0, 0), 0);
        let r = u32::from_ne_bytes(bytes(BUF)) as u64;
        let w = u32::from_ne_bytes(bytes(BUF + 4)) as u64;
        kassert_eq!(call(__NR_write, w, BUF, 1), 1);
        ctl(ep, 1, fd, lumen_epoll::EPOLLIN, 1);
        ctl(ep, 1, r, lumen_epoll::EPOLLIN, 2);
        let p = process::current_process();
        p.sandboxed.store(true, Ordering::Release);
        kassert_eq!(wait_two(ep, 0), 2);
        kassert_eq!(pair(), [(lumen_epoll::EPOLLERR, 1), (lumen_epoll::EPOLLIN, 2)]);
        kassert_eq!(wait(ep, 0), 1);
        let first = event();
        kassert_eq!(wait(ep, 0), 1);
        kassert!(first != event());
        p.sandboxed.store(false, Ordering::Release);
        for f in [r, w, ep] {
            close(f);
        }
        Ok(())
    })
}

fn denied_rearm_and_nesting() -> TestResult {
    run(|fd| {
        kassert_eq!(attach(fd), 0);
        let inner = watch(fd, READ);
        let outer = watch(inner, PollMask::IN);
        let waiter = process::spawn_test_thread(move |_| wait(outer, u64::MAX))?;
        kassert!(waiter.settle());
        let p = process::current_process();
        p.install_net_namespace(crate::net::namespace::NetNs::new(0, None).map_err(|_| "namespace")?);
        kassert_eq!(waiter.join()?, 1);
        kassert_eq!(event(), (lumen_epoll::EPOLLIN, 97));
        kassert_eq!(wait(outer, 0), 0);
        // Leave the inner denial pending. A different, authorized process
        // rearming the outer watch sees an idle device.
        let waiter = process::spawn_test_thread(move |_| wait(outer, u64::MAX))?;
        kassert!(waiter.settle());
        let target = file(inner);
        let ep = file(outer).epoll().unwrap().clone();
        process::in_test_process(move |_| {
            kassert!(allowed(&process::current_process()));
            ep.ctl_mod(&target, inner as i32, lumen_epoll::EPOLLIN | lumen_epoll::EPOLLET, 96).map_err(|_| "outer MOD")
        })??;
        kassert_eq!(waiter.join()?, 1);
        kassert_eq!(event(), (lumen_epoll::EPOLLIN, 96));
        kassert_eq!(wait(outer, 0), 0);
        ctl(outer, 3, inner, lumen_epoll::EPOLLIN | lumen_epoll::EPOLLET, 97);
        kassert_eq!(wait(outer, 0), 1);
        kassert_eq!(wait(inner, 0), 1);
        kassert_eq!(event(), (lumen_epoll::EPOLLERR, 97));
        let waiter = process::spawn_test_thread(move |_| wait(inner, u64::MAX))?;
        kassert!(waiter.settle());
        ctl(inner, 3, fd, lumen_epoll::EPOLLET | lumen_epoll::EPOLLIN, 98);
        kassert_eq!(waiter.join()?, 1);
        kassert_eq!(event(), (lumen_epoll::EPOLLERR, 98));
        ctl(inner, 3, fd, lumen_epoll::EPOLLET | lumen_epoll::EPOLLIN, 99);
        kassert_eq!(wait(outer, 0), 1);
        kassert_eq!(event(), (lumen_epoll::EPOLLIN, 97));
        kassert_eq!(wait(inner, 0), 1);
        kassert_eq!(event(), (lumen_epoll::EPOLLERR, 99));
        queue(fd, 7, 64);
        kassert_eq!(wait(outer, 0), 0);
        p.install_net_namespace(crate::net::namespace::NetNs::initial());
        kassert_eq!(wait(outer, 0), 1);
        kassert_eq!(event(), (lumen_epoll::EPOLLIN, 97));
        kassert_eq!(wait(inner, 0), 1);
        kassert_eq!(event(), (lumen_epoll::EPOLLIN, 99));
        close(outer);
        close(inner);
        Ok(())
    })
}

fn nested_shared_delivery() -> TestResult {
    use lumen_epoll::{EPOLLET, EPOLLIN};
    for max in [2, 1] {
        run(move |fd| {
            kassert_eq!(attach(fd), 0);
            let inner = watch(fd, READ);
            let outer = watch(inner, PollMask::IN);
            kassert_eq!(call(__NR_pipe2, BUF, 0, 0), 0);
            let r = u32::from_ne_bytes(bytes(BUF)) as u64;
            let w = u32::from_ne_bytes(bytes(BUF + 4)) as u64;
            ctl(inner, 1, r, EPOLLIN | EPOLLET, 2);
            kassert_eq!(call(__NR_write, w, BUF, 1), 1);
            let p = process::current_process();
            p.sandboxed.store(true, Ordering::Release);
            kassert_eq!(syscall(__NR_epoll_wait, [outer, EVENT, max, 0, 0, 0]), 1);
            kassert_eq!(event(), (EPOLLIN, 97));
            kassert_eq!(wait_two(outer, 0), 0);
            p.sandboxed.store(false, Ordering::Release);
            for f in [outer, inner, r, w] {
                close(f);
            }
            Ok(())
        })?;
    }
    Ok(())
}

fn nested_oneshot() -> TestResult {
    use lumen_epoll::{EPOLLIN, EPOLLONESHOT};
    run(|fd| {
        kassert_eq!(attach(fd), 0);
        let inner = watch(fd, READ);
        let outer = call(__NR_epoll_create1, 0, 0, 0);
        ctl(outer, 1, inner, EPOLLIN | EPOLLONESHOT, 3);
        kassert_eq!(call(__NR_pipe2, BUF, 0, 0), 0);
        let r = u32::from_ne_bytes(bytes(BUF)) as u64;
        let w = u32::from_ne_bytes(bytes(BUF + 4)) as u64;
        ctl(inner, 1, r, EPOLLIN, 2);
        let p = process::current_process();
        p.sandboxed.store(true, Ordering::Release);
        kassert_eq!(wait(outer, 0), 1);
        kassert_eq!(event(), (EPOLLIN, 3));
        kassert_eq!(call(__NR_write, w, BUF, 1), 1);
        kassert_eq!(wait(outer, 0), 0);
        kassert_eq!(poll(outer, 0), 0);
        ctl(inner, 3, fd, EPOLLIN, 4);
        kassert_eq!(wait(outer, 0), 0);
        ctl(outer, 3, inner, EPOLLIN | EPOLLONESHOT, 5);
        kassert_eq!(wait_two(outer, 0), 1);
        kassert_eq!(event(), (EPOLLIN, 5));
        kassert_eq!(wait(outer, 0), 0);
        p.sandboxed.store(false, Ordering::Release);
        for f in [outer, inner, r, w] {
            close(f);
        }
        Ok(())
    })
}

fn duplicate_terminal(denied: bool) -> TestResult {
    run(move |fd| {
        kassert_eq!(attach(fd), 0);
        let dup = call(__NR_dup, fd, 0, 0);
        let ep = watch(fd, READ);
        ctl(ep, 1, dup, lumen_epoll::EPOLLET | lumen_epoll::EPOLLIN, 98);
        let p = process::current_process();
        if denied {
            p.sandboxed.store(true, Ordering::Release);
            kassert_eq!(wait_two(ep, 0), 2);
        }
        let waiter = process::spawn_test_thread(move |_| wait_two(ep, u64::MAX))?;
        kassert!(waiter.settle());
        close(fd);
        close(dup);
        kassert_eq!(waiter.join()?, 2);
        let mask = if denied { lumen_epoll::EPOLLERR } else { lumen_epoll::EPOLLERR | lumen_epoll::EPOLLHUP };
        kassert_eq!(pair(), [(mask, 97), (mask, 98)]);
        p.sandboxed.store(false, Ordering::Release);
        kassert_eq!(wait_two(ep, 0), 0);
        close(ep);
        kassert_eq!(open(true), fd);
        Ok(())
    })
}
