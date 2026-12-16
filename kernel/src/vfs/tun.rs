//! One Ethernet frame per operation. The description survives in-flight I/O,
//! but its authority over the boot interface ends with its last descriptor.
use super::KernelPollHead;
use crate::{
    linux::{errno, general, ifreq::IFREQ_LEN, process},
    net::stack::{self, tap},
    sched,
    sync::SleepMutex,
    user::{copy_from_user, copy_to_user, user_range_valid},
};
use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use lumen_net::{ETH_FRAME_MAX, NetDevice, NetError, tun::*};
use lumen_vfs::{AccessMode, PollDefer, PollGuard, PollMask, PollWaker, Pollable};

const _: () = assert!(IOVEC_SIZE == size_of::<general::iovec>());
pub(crate) const SCRATCH_BYTES: usize = general::UIO_MAXIOV as usize * IOVEC_SIZE;

pub(crate) const READ: PollMask = PollMask::IN.union(PollMask::RDNORM);
pub(crate) const WRITE: PollMask = PollMask::OUT.union(PollMask::WRNORM);
pub(crate) const END: PollMask = PollMask::ERR.union(PollMask::HUP);

pub(crate) fn check() -> Result<(), u32> {
    let t = process::try_current_thread().ok_or(errno::EPERM)?;
    if allowed(t.process()) { Ok(()) } else { Err(errno::EPERM) }
}
pub(crate) fn allowed(p: &process::Process) -> bool {
    let c = p.creds();
    c.uids().effective == 0
        && c.capable(lumen_cred::CAP_NET_ADMIN)
        && !p.sandboxed.load(Ordering::Acquire)
        && p.net_namespace().is_initial()
}

pub(crate) struct File {
    pub id: u64,
    pub generation: AtomicU64,
    pub head: KernelPollHead,
    pub adding: SleepMutex<()>,
    closed: AtomicBool,
    #[cfg(feature = "ktest")]
    poll_checks: AtomicU64,
}
impl File {
    pub fn new(id: u64) -> Self {
        Self {
            id,
            generation: AtomicU64::new(0),
            head: KernelPollHead::new(),
            adding: SleepMutex::new(()),
            closed: AtomicBool::new(false),
            #[cfg(feature = "ktest")]
            poll_checks: AtomicU64::new(0),
        }
    }
    pub fn closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }
    pub fn detach(&self) {
        {
            let _guard = self.adding.lock();
            self.closed.store(true, Ordering::Release);
        }
        let _ = tap::link(self, None);
        self.head.notify(END);
    }
    pub fn readiness(&self) -> PollMask {
        let mask = tap::queues(self, |q| {
            let (rx, tx) = q.depths();
            let mut mask = PollMask::EMPTY;
            if rx < SLOTS {
                mask |= WRITE;
            }
            if tx != 0 {
                mask |= READ;
            }
            mask
        });
        if self.closed() { END } else { mask.unwrap_or(PollMask::ERR) }
    }

    pub fn ioctl(&self, cmd: u32, arg: u64) -> Result<u64, u32> {
        let mut req = [0; IFREQ_LEN];
        match cmd {
            TUNSETIFF => {
                copy_from_user(&mut req, arg).map_err(|_| errno::EFAULT)?;
                if self.generation.load(Ordering::Acquire) != 0 {
                    return Err(errno::EEXIST);
                }
                if !valid_request(&req) {
                    return Err(errno::EINVAL);
                }
                let first = tap::reserve(self)?;
                let result = (|| {
                    let seed = crate::rng::u64().map_err(|_| errno::EAGAIN)?;
                    let mut mac: [u8; 6] = seed.to_le_bytes()[..6].try_into().unwrap();
                    mac[0] = (mac[0] & !3) | 2;
                    let mac = Mac::new(mac).expect("locally administered unicast");
                    let queues = first.then(|| Tap::new(mac)).transpose().map_err(|_| errno::ENOMEM)?;
                    copy_to_user(arg, &ifreq(None)).map_err(|_| errno::EFAULT)?;
                    check()?;
                    tap::commit(self, queues, mac, seed)
                })();
                if result.is_err() {
                    tap::cancel(self);
                }
                result?;
            }
            TUNSETOFFLOAD | TUNGETIFF | SIOCGIFHWADDR | SIOCSIFHWADDR => {
                let mac = tap::queues(self, |q| q.info().mac)?;
                match cmd {
                    TUNSETOFFLOAD => {
                        if arg != 0 {
                            return Err(errno::EINVAL);
                        }
                    }
                    SIOCSIFHWADDR => {
                        copy_from_user(&mut req, arg).map_err(|_| errno::EFAULT)?;
                        let new = hardware_address(&req)
                            .map_err(|e| if e == NetError::Inval { errno::EINVAL } else { errno::EADDRNOTAVAIL })?;
                        check()?;
                        tap::link(self, Some(new))?;
                    }
                    _ => copy_to_user(arg, &ifreq((cmd == SIOCGIFHWADDR).then_some(mac))).map_err(|_| errno::EFAULT)?,
                }
            }
            _ => return Err(errno::ENOTTY),
        }
        Ok(0)
    }

    pub fn transfer(
        &self,
        addr: u64,
        count: u64,
        vector: bool,
        write: bool,
        nonblock: bool,
        pos: u64,
    ) -> Result<u64, u32> {
        check()?;
        if count == 0 {
            return Ok(0);
        }
        if vector {
            if count > u64::from(general::UIO_MAXIOV) {
                return Err(errno::EINVAL);
            }
            let thread = process::current_thread();
            let mut scratch = thread.tun_scratch.lock();
            let bytes = &mut scratch[..count as usize * IOVEC_SIZE];
            copy_from_user(bytes, addr).map_err(|_| errno::EFAULT)?;
            self.frame(bytes, write, nonblock, pos)
        } else {
            let mut scalar = [0; IOVEC_SIZE];
            scalar[..8].copy_from_slice(&addr.to_ne_bytes());
            scalar[8..].copy_from_slice(&count.to_ne_bytes());
            self.frame(&scalar, write, nonblock, pos)
        }
    }

    fn frame(&self, iov: &[u8], write: bool, nonblock: bool, pos: u64) -> Result<u64, u32> {
        let len = spans(iov).try_fold(0usize, |total, (_, n)| {
            total.checked_add(n).filter(|&t| t <= isize::MAX as usize).ok_or(errno::EINVAL)
        })?;
        if len == 0 {
            return Ok(0);
        }
        if spans(iov).any(|(p, n)| !user_range_valid(p as u64, n)) {
            return Err(errno::EFAULT);
        }
        // Linux fs/read_write.c:rw_verify_area checks the end even when
        // the driver ignores the position.
        if pos > i64::MAX as u64 - len as u64 {
            return Err(errno::EINVAL);
        }
        tap::queues(self, |_| ())?;
        let mut frame = [0; ETH_FRAME_MAX];
        if write {
            let discard = classify(len).map_err(|_| errno::EINVAL)? == Write::Discard;
            let mut at = 0;
            for (mut base, mut left) in spans(iov) {
                while left > 0 {
                    if discard && at != 0 && sched::current_sigpending() {
                        return Err(errno::EINTR);
                    }
                    let n = left.min(frame.len());
                    let start = if discard { 0 } else { at };
                    copy_from_user(&mut frame[start..start + n], base as u64).map_err(|_| errno::EFAULT)?;
                    at += n;
                    left -= n;
                    base += n;
                }
            }
            check()?;
            if discard {
                tap::queues(self, |q| q.counters.rx_drops += 1)?;
            } else {
                self.wait(nonblock, |q| q.inject(&frame[..len]).ok())?;
                stack::kick();
            }
            return Ok(len as u64);
        }
        let n = self.wait(nonblock, |q| q.read(&mut frame))?.min(len);
        stack::kick();
        Ok(Self::scatter(iov, &frame[..n]))
    }

    fn scatter(iov: &[u8], frame: &[u8]) -> u64 {
        let n = frame.len();
        let mut at = 0;
        for (base, span) in spans(iov) {
            let end = n.min(at + span);
            if copy_to_user(base as u64, &frame[at..end]).is_err() {
                // Linux's no-PI path consumes the packet and reports the clamped length.
                tap::read_fault();
                break;
            }
            at = end;
            if at == n {
                break;
            }
        }
        n as u64
    }

    fn wait<R>(&self, nonblock: bool, mut attempt: impl FnMut(&mut Tap) -> Option<R>) -> Result<R, u32> {
        check()?;
        if let Some(r) = tap::queues(self, &mut attempt)? {
            return Ok(r);
        }
        if nonblock {
            return Err(errno::EAGAIN);
        }
        let waiter = Arc::new(Waiter { fired: AtomicBool::new(false), queue: sched::WaitQueue::new() });
        let _device = self.head.subscribe(waiter.clone());
        let _caller = process::current_process().tun_authority.subscribe(waiter.clone());
        loop {
            waiter.fired.store(false, Ordering::SeqCst);
            check()?;
            if let Some(r) = tap::queues(self, &mut attempt)? {
                return Ok(r);
            }
            if matches!(
                waiter.queue.wait_interruptible(None, || waiter.fired.load(Ordering::SeqCst)),
                sched::Wake::Interrupted
            ) {
                return Err(errno::EINTR);
            }
        }
    }
}

struct Waiter {
    fired: AtomicBool,
    queue: sched::WaitQueue,
}
impl PollWaker for Waiter {
    fn wake(&self, _: PollMask, _: &mut PollDefer) {
        self.fired.store(true, Ordering::SeqCst);
        self.queue.wake_one();
    }
}
impl Pollable for File {
    fn poll(&self, _: AccessMode, waker: Option<&Arc<dyn PollWaker>>) -> (PollMask, Option<PollGuard>) {
        #[cfg(feature = "ktest")]
        self.poll_checks.fetch_add(1, Ordering::Relaxed);
        let guard = waker.map(|w| self.head.subscribe(w.clone()));
        (if check().is_ok() { self.readiness() } else { PollMask::ERR }, guard)
    }
}

#[cfg(feature = "ktest")]
pub(crate) mod tests;
crate::ktest!(
    fn tun_io_and_poll() {
        tests::io_and_poll()
    }
);
crate::ktest!(
    fn tun_readv_faults() {
        tests::readv_faults()
    }
);
crate::ktest!(
    fn tun_vectored_no_alloc() {
        tests::vectored_no_alloc()
    }
);
crate::ktest!(
    fn tun_blocking_io() {
        tests::blocking_io()
    }
);
crate::ktest!(
    fn tun_authority_wakes_waiters() {
        tests::waiters(false)
    }
);
crate::ktest!(
    fn tun_last_close_wakes_waiters() {
        tests::waiters(true)
    }
);
