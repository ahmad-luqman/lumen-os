//! Serialized network stack and its sole polling thread (M9 B3, #474).

pub(crate) mod tap;
#[cfg(feature = "ktest")]
pub(super) mod tun_tests;
use super::config::{self, EthState, NetConfig};
use super::inet::InetSocket;
use super::virtio_net::{self, VirtioNet};
use crate::sched::{self, WaitQueue};
use crate::sync::{SleepMutex, SleepMutexGuard};
use alloc::boxed::Box;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};
#[cfg(feature = "ktest")]
use core::sync::atomic::AtomicU64;
use core::sync::atomic::{AtomicBool, AtomicPtr, AtomicU8, AtomicUsize, Ordering};
use lumen_net::BufSizes;
use lumen_net::{
    Budget, EthConfig, IfaceId, Instant, Loopback, NET_ENTRIES, NET_SOCKETS, NetError, SockId, Stack, prepare_tcp,
};
pub(crate) use tap::EthDevice;

const BATCH: usize = 32;

static STACK: AtomicPtr<NetStack> = AtomicPtr::new(core::ptr::null_mut());
#[repr(u8)]
enum Startup {
    Waiting,
    Failed,
    Up,
}
static STARTUP: AtomicU8 = AtomicU8::new(Startup::Waiting as u8);
static STARTED: WaitQueue = WaitQueue::new();

pub(super) fn startup_status() -> &'static str {
    match STARTUP.load(Ordering::Acquire) {
        n if n == Startup::Up as u8 => "up",
        n if n == Startup::Failed as u8 => "failed",
        _ => "waiting for entropy",
    }
}

type Notifications = Vec<(Arc<InetSocket>, bool)>;
type Shortfalls = Vec<(SockId, IfaceId, usize, BufSizes)>;
#[cfg(feature = "ktest")]
static TEST_NOW: AtomicU64 = AtomicU64::new(u64::MAX);

/// Both fixed SocketSets are reserved even without a NIC; packet buffers
/// and Lumen's bookkeeping are additional, separately reserved storage.
pub const SET_STORAGE_BYTES: usize = 2 * NET_SOCKETS * size_of::<smoltcp::iface::SocketStorage<'static>>();

/// Loopback (`lo`) MTU configured on Lumen's loopback device and reported by
/// `SIOCGIFMTU`. Deliberately 1 byte below Linux's `65536` (`64 * 1024` in
/// `drivers/net/loopback.c`) because `lumen_net::Loopback` caps MTU at `65535`.
pub(crate) const LO_MTU: usize = 65535;

pub struct NetStack {
    inner: SleepMutex<NetInner>,
    kicked: AtomicBool,
    wake: WaitQueue,
    budget: &'static Budget,
    refill_failures: AtomicUsize,
    #[cfg(feature = "ktest")]
    owner: AtomicU64,
    #[cfg(feature = "ktest")]
    rounds: AtomicU64,
    #[cfg(feature = "ktest")]
    pause: AtomicBool,
    #[cfg(feature = "ktest")]
    paused: AtomicBool,
    #[cfg(feature = "ktest")]
    suppress_inline_lo: AtomicBool,
    #[cfg(feature = "ktest")]
    pause_wq: WaitQueue,
}

struct NetInner {
    stack: Stack<EthDevice>,
    entries: Box<[Option<Entry>]>,
    eth: EthState,
    config: NetConfig,
    pending: Option<u64>,
    tap_owner: Option<u64>,
    generation: u64,
}

struct Entry {
    id: SockId,
    sock: Weak<InetSocket>,
    warned: bool,
}

const IDLE_POLL_NS: u64 = 100_000_000;

fn idle_deadline(now_ns: u64, time: Instant, next: Option<Instant>) -> u64 {
    let delta = next.map_or(u64::MAX, |next| {
        (next.total_micros().saturating_sub(time.total_micros()).max(0) as u64).saturating_mul(1000)
    });
    now_ns.saturating_add(delta.min(IDLE_POLL_NS))
}

fn reserved<T>(capacity: usize) -> Result<Vec<T>, NetError> {
    let mut v = Vec::new();
    v.try_reserve_exact(capacity).map_err(|_| NetError::NoMem)?;
    Ok(v)
}

fn boxed<T>(value: T) -> Result<Box<T>, NetError> {
    let mut storage = reserved(1)?;
    storage.push(value);
    let ptr = Box::into_raw(storage.into_boxed_slice()).cast::<T>();
    // SAFETY: the boxed slice has exactly one initialized T; its allocation
    // has the same layout and ownership as Box<T> and is consumed once.
    Ok(unsafe { Box::from_raw(ptr) })
}

struct Guard<'a> {
    inner: SleepMutexGuard<'a, NetInner>,
    #[cfg(feature = "ktest")]
    owner: &'a AtomicU64,
}
impl Deref for Guard<'_> {
    type Target = NetInner;
    fn deref(&self) -> &NetInner {
        &self.inner
    }
}
impl DerefMut for Guard<'_> {
    fn deref_mut(&mut self) -> &mut NetInner {
        &mut self.inner
    }
}
impl Drop for Guard<'_> {
    fn drop(&mut self) {
        #[cfg(feature = "ktest")]
        self.owner.store(0, Ordering::Release);
    }
}

/// Monotonic clock converted to smoltcp's microsecond units.
pub fn now() -> Instant {
    #[cfg(feature = "ktest")]
    {
        let instant = TEST_NOW.load(Ordering::SeqCst);
        if instant != u64::MAX {
            return Instant::from_micros(instant as i64);
        }
    }
    Instant::from_micros((crate::time::now_ns() / 1000) as i64)
}

struct PollResult {
    deadline: u64,
    answered: bool,
    before_poll: u64,
    after_poll: u64,
}

impl NetStack {
    pub(super) fn new(budget: &'static Budget, seed: u64) -> Result<Self, NetError> {
        let stack = Stack::try_new(Loopback::try_new(LO_MTU, 16)?, now(), seed)?;
        let mut entries = reserved(NET_ENTRIES)?;
        entries.resize_with(NET_ENTRIES, || None);
        Ok(Self {
            inner: SleepMutex::new(NetInner {
                stack,
                entries: entries.into_boxed_slice(),
                eth: EthState::NoDevice,
                config: NetConfig::Off,
                pending: None,
                tap_owner: None,
                generation: 0,
            }),
            kicked: AtomicBool::new(true),
            wake: WaitQueue::new(),
            budget,
            refill_failures: AtomicUsize::new(0),
            #[cfg(feature = "ktest")]
            owner: AtomicU64::new(0),
            #[cfg(feature = "ktest")]
            rounds: AtomicU64::new(0),
            #[cfg(feature = "ktest")]
            pause: AtomicBool::new(false),
            #[cfg(feature = "ktest")]
            paused: AtomicBool::new(false),
            #[cfg(feature = "ktest")]
            suppress_inline_lo: AtomicBool::new(false),
            #[cfg(feature = "ktest")]
            pause_wq: WaitQueue::new(),
        })
    }
    pub fn get() -> &'static Self {
        Self::try_get().expect("network stack not initialized")
    }
    pub(super) fn try_get() -> Option<&'static Self> {
        let ptr = STACK.load(Ordering::Acquire);
        // SAFETY: init publishes a fully initialized, leaked Box once. It
        // is never removed; mutable state is behind inner or atomics.
        unsafe { ptr.as_ref() }
    }
    fn lock(&self) -> Guard<'_> {
        #[cfg(feature = "ktest")]
        assert!(!self.held_by_me(), "recursive NetStack::inner acquisition");
        let inner = self.inner.lock();
        #[cfg(feature = "ktest")]
        self.owner.store(sched::running_id_here().map_or(0, |(id, _)| id), Ordering::Release);
        Guard {
            inner,
            #[cfg(feature = "ktest")]
            owner: &self.owner,
        }
    }
    /// Runs bounded, allocation-free work with exclusive stack access.
    /// Callers must not copy user memory; interface polling belongs to the
    /// `net` thread, except [`Self::poll_loopback_inline`] for UDP/ICMP sends
    /// and [`Self::flush_abortive_close`] for TCP linger-zero close (ARCHITECTURE section 7). After mutations,
    /// call kick; socket operations use InetSocket::with to also notify inline.
    /// Never drop an InetSocket or call InetSocket::from_id_in/accepted inside this closure.
    pub(super) fn with<R>(&self, f: impl FnOnce(&mut Stack<EthDevice>) -> R) -> R {
        f(&mut self.lock().stack)
    }
    /// Shared TCP/UDP automatic port range exposed by procfs.
    pub fn local_port_range(&self) -> (u16, u16) {
        self.with(|s| s.local_port_range())
    }
    /// Serialize range updates with bind and connect; existing sockets are unchanged.
    pub fn set_local_port_range(&self, min: u16, max: u16) -> Result<(), NetError> {
        self.with(|s| s.set_local_port_range(min, max))
    }
    /// Set this stack's work flag and wake its own queue, then forward private
    /// work to the boot worker's queue. Safe in the device interrupt handler.
    pub fn kick(&self) {
        self.kicked.store(true, Ordering::Release);
        self.wake.wake_one();
        if let Some(boot) = Self::try_get()
            && !core::ptr::eq(boot, self)
        {
            boot.kick();
        }
    }
    /// Shared budget for preparations made before taking the stack lock.
    #[cfg_attr(not(feature = "ktest"), allow(dead_code))] // C3/C4/C6 preparations
    pub fn budget(&self) -> &'static Budget {
        self.budget
    }
    /// Registers a live identity once; stale callers cannot replace its generation.
    pub fn register(&self, id: SockId, sock: &Arc<InetSocket>) {
        if !self.register_current(id, sock) {
            log::warn!(target: "net", "register called with absent socket {id:?}");
            debug_assert!(false, "register requires a live stack identity");
        }
    }
    // The rejection is separately testable without invoking the public
    // contract's debug assertion (kernel tests cannot catch a panic).
    fn register_current(&self, id: SockId, sock: &Arc<InetSocket>) -> bool {
        let mut inner = self.lock();
        assert_eq!(id, sock.id());
        if !inner.stack.contains(id) {
            return false;
        }
        if let Some(entry) = &inner.entries[id.index()] {
            assert!(entry.id != id || entry.sock.strong_count() == 0, "socket registered twice");
        }
        inner.entries[id.index()] = Some(Entry { id, sock: Arc::downgrade(sock), warned: false });
        true
    }
    /// Removes a released socket without disturbing a recycled generation.
    pub fn unregister(&self, id: SockId) {
        let mut inner = self.lock();
        if inner.entries[id.index()].as_ref().is_some_and(|entry| entry.id == id) {
            inner.entries[id.index()] = None;
        }
    }
    /// Drains up to `ids.len()` dirty socket IDs under `inner` into a fixed
    /// stack batch (zero allocation), returning whether more dirty IDs remain.
    /// Caller MUST release `inner` before calling [`Self::notify_batch`] so
    /// `Arc<InetSocket>` drops and `PollHead::notify` run unlocked.
    fn drain_batch(
        inner: &mut NetInner,
        ids: &mut [Option<SockId>],
        batch: &mut [Option<(Arc<InetSocket>, bool)>],
    ) -> bool {
        let (count, more) = inner.stack.drain_changed(ids);
        let NetInner { entries, .. } = &*inner;
        for (dst, slot) in batch.iter_mut().zip(&mut ids[..count]) {
            if let Some(id) = slot.take()
                && let Some(sock) = entries[id.index()].as_ref().and_then(|entry| entry.sock.upgrade())
            {
                let current = sock.id() == id;
                // Even a mismatched last Arc must drop outside `inner`:
                // `InetSocket::drop` takes this lock again.
                *dst = Some((sock, current));
            }
        }
        more
    }
    fn notify_batch(batch: &mut [Option<(Arc<InetSocket>, bool)>]) {
        for item in batch {
            if let Some((sock, current)) = item.take()
                && current
            {
                sock.notify();
            }
        }
    }
    /// Runs bounded loopback (`lo`) delivery passes in the sender's context
    /// after a UDP/ICMP loopback send (mirroring Linux's inline `loopback_xmit`
    /// -> `__netif_rx`, `NET_RX` softirq on `local_bh_enable`).
    ///
    /// Loops bounded `RX_BUDGET` passes until `sender`'s datagram is emitted
    /// and consumed from `lo`'s finite ring (at most `lo_capacity.div_ceil(RX_BUDGET) + 2`
    /// passes), releasing `NetStack::inner` after every pass so no pass holds
    /// `inner` across more than one `RX_BUDGET`, with zero heap allocations and
    /// zero user copies under `inner`. Drains at most two 32-socket batches per
    /// pass and hands any leftover `lo` frames, undrained notifications, or
    /// tightened timer deadlines to the `net` worker via `kick()`. Must be
    /// called with no socket I/O lock (Lock 0) held.
    pub fn poll_loopback_inline(&self, sender: SockId) {
        #[cfg(feature = "ktest")]
        if self.suppress_inline_lo.load(Ordering::Acquire) {
            return;
        }
        const EXTRA_DRAIN_BATCHES: usize = 1;
        let mut ids: [Option<SockId>; BATCH] = [None; BATCH];
        let mut batch: [Option<(Arc<InetSocket>, bool)>; BATCH] = [const { None }; BATCH];

        let mut frames_to_consume: Option<usize> = None;
        let mut reply_tracked = false;
        let mut kick = false;
        let mut pass = 0usize;
        let mut max_passes = 1usize;

        loop {
            let (poll, tx_pending, is_icmp, lo_queued, mut remaining) = {
                let mut inner = self.lock();
                if pass == 0 {
                    max_passes = inner.stack.lo_max_passes();
                }
                let poll = inner.stack.poll_loopback(now());
                let tx_pending = inner.stack.lo_tx_pending(sender);
                let is_icmp = inner.stack.is_icmp(sender);
                let lo_queued = inner.stack.lo_queued();
                let remaining = Self::drain_batch(&mut inner, &mut ids, &mut batch);
                (poll, tx_pending, is_icmp, lo_queued, remaining)
            };
            Self::notify_batch(&mut batch);
            let mut extra = 0;
            while remaining && extra < EXTRA_DRAIN_BATCHES {
                remaining = {
                    let mut inner = self.lock();
                    Self::drain_batch(&mut inner, &mut ids, &mut batch)
                };
                Self::notify_batch(&mut batch);
                extra += 1;
            }
            kick |= poll.more || poll.earlier_deadline || remaining;

            let delivered = match frames_to_consume {
                None if tx_pending => false,
                None => {
                    let left = poll.queued_after_egress.saturating_sub(poll.popped);
                    if left == 0 && is_icmp && !reply_tracked && lo_queued > 0 {
                        reply_tracked = true;
                        frames_to_consume = Some(lo_queued);
                        false
                    } else if left == 0 {
                        true
                    } else {
                        frames_to_consume = Some(left);
                        false
                    }
                }
                Some(left) => {
                    let next = left.saturating_sub(poll.popped);
                    if next == 0 && is_icmp && !reply_tracked && lo_queued > 0 {
                        reply_tracked = true;
                        frames_to_consume = Some(lo_queued);
                        false
                    } else if next == 0 {
                        true
                    } else {
                        frames_to_consume = Some(next);
                        false
                    }
                }
            };
            pass += 1;
            if delivered || pass >= max_passes {
                break;
            }
        }
        if kick {
            self.kick();
        }
    }

    /// Flush pending descriptor-owned TCP data before linger-zero close.
    /// Each pass releases inner before notifying; PausedWorker suppresses this too.
    pub fn flush_abortive_close(&self, id: SockId) {
        #[cfg(feature = "ktest")]
        if self.suppress_inline_lo.load(Ordering::Acquire) {
            return;
        }
        let max_passes = self.with(|s| s.lo_max_passes());
        let mut ids = [None; BATCH];
        let mut batch = [const { None }; BATCH];
        for _ in 0..max_passes {
            {
                let mut inner = self.lock();
                if !inner.stack.abortive_close_needs_flush(id) {
                    break;
                }
                let _ = inner.stack.poll_loopback(now());
                Self::drain_batch(&mut inner, &mut ids, &mut batch);
            }
            Self::notify_batch(&mut batch);
        }
        // The worker drains remaining notifications, frames and timer work.
        self.kick();
    }

    #[cfg(feature = "ktest")]
    pub fn rounds(&self) -> u64 {
        self.rounds.load(Ordering::Acquire)
    }
    #[cfg(feature = "ktest")]
    pub fn held_by_me(&self) -> bool {
        let me = sched::running_id_here().map_or(0, |(id, _)| id);
        me != 0 && self.owner.load(Ordering::Acquire) == me
    }
    fn refill_failed(&self, id: SockId, error: NetError) {
        let warn = {
            let mut inner = self.lock();
            match inner.entries[id.index()].as_mut().filter(|entry| entry.id == id) {
                Some(entry) => !core::mem::replace(&mut entry.warned, true),
                // The listener may have closed while its preparation failed.
                // Still report that failure, without touching a recycled slot.
                None => true,
            }
        };
        if warn {
            self.refill_failures.fetch_add(1, Ordering::Relaxed);
            log::warn!(target: "net", "listener {id:?}: pool refill failed: {error:?} (once per episode)");
        }
    }
    fn refill_succeeded(&self, id: SockId) {
        let mut inner = self.lock();
        if inner.stack.shortfalls().iter().any(|(listener, _, _)| *listener == id) {
            return;
        }
        if let Some(entry) = inner.entries[id.index()].as_mut().filter(|entry| entry.id == id) {
            entry.warned = false;
        }
    }
    fn poll_once(&self, notifications: &mut Notifications, shortfalls: &mut Shortfalls) -> PollResult {
        let (more, next, time, now_ns, answered, before_poll, after_poll, lease_outcome, tap_wake) = {
            let mut inner = self.lock();
            // Sample immediately before looking at the device, including
            // IRQs that arrived while acquisition of inner was blocked.
            let before_poll = virtio_net::BELL.rings();
            let before = inner.stack.device_mut().and_then(EthDevice::virtio).map(|device| device.completions());
            let progress = inner.stack.device().and_then(EthDevice::progress);
            if let Some(device) = inner.stack.device_mut().and_then(EthDevice::virtio) {
                device.selftest_step();
            }
            let now_ns = crate::time::now_ns();
            let time = now();
            let round = inner.stack.poll_round(time);
            let lease_outcome = match round.lease {
                Some(Ok(event)) => inner.eth.apply_lease(event).map(Ok),
                Some(Err(err)) => inner.eth.note_dhcp_config_error().then_some(Err(err)),
                None => None,
            };
            let (usable, full) = inner.stack.device_mut().map_or((true, false), |d| (d.usable(), d.tx_full()));
            let next = lumen_net::worker_deadline(
                usable,
                full,
                inner.stack.poll_at(time),
                inner.stack.poll_at_while_eth_blocked(time),
            );
            let answered =
                inner.stack.device_mut().and_then(EthDevice::virtio).map(|device| device.completions()) != before;
            let NetInner { stack, entries, .. } = &mut *inner;
            for id in stack.changed() {
                if let Some(sock) = entries[id.index()].as_ref().and_then(|entry| entry.sock.upgrade()) {
                    let current = sock.id() == *id;
                    // Even a mismatched last Arc must be dropped outside
                    // inner: InetSocket::drop takes this lock again.
                    debug_assert!(notifications.len() < notifications.capacity());
                    notifications.push((sock, current));
                }
            }
            for &(id, iface, count) in stack.shortfalls() {
                if let Some(sizes) = stack.listener_sizes(id) {
                    debug_assert!(shortfalls.len() < shortfalls.capacity());
                    shortfalls.push((id, iface, count, sizes));
                }
            }
            // A ring during the round is an answered interrupt, not a
            // missed one. Keep before_poll as seen so it prompts a recheck.
            let after_poll = virtio_net::BELL.rings();
            (round.more, next, time, now_ns, answered, before_poll, after_poll, lease_outcome, inner.tap_wake(progress))
        };
        if let Some((head, read, write)) = tap_wake {
            if read {
                head.notify(crate::vfs::tun::READ);
            }
            if write {
                head.notify(crate::vfs::tun::WRITE);
            }
        }
        match lease_outcome {
            Some(Ok(change)) => config::log_lease_change(change),
            Some(Err(error)) => config::log_dhcp_config_error(error),
            None => {}
        }
        for (sock, current) in notifications.drain(..) {
            if current {
                sock.notify();
            }
        }
        let mut installed = false;
        for (id, iface, count, sizes) in shortfalls.drain(..) {
            for _ in 0..count {
                let result =
                    prepare_tcp(self.budget, sizes).and_then(|prep| self.with(|s| s.refill(id, iface, prep, now())));
                match result {
                    Ok(true) => {
                        installed = true;
                        self.refill_succeeded(id);
                    }
                    Ok(false) => break,
                    Err(error) => {
                        self.refill_failed(id, error);
                        break;
                    }
                }
            }
        }
        #[cfg(feature = "ktest")]
        self.rounds.fetch_add(1, Ordering::SeqCst);
        // Immediate receive work wins over Ethernet backpressure. An
        // expired egress deadline on a full TX queue must not busy-loop.
        let deadline = if more || installed { 0 } else { idle_deadline(now_ns, time, next) };
        PollResult { deadline, answered, before_poll, after_poll }
    }

    fn run(&self, mut notifications: Notifications, mut shortfalls: Shortfalls) -> ! {
        // Reserved before spawn; neither vector grows while inner is held.
        let mut seen = virtio_net::BELL.rings();
        let mut deadline = 0;
        loop {
            #[cfg(feature = "ktest")]
            if self.pause.load(Ordering::Acquire) {
                self.paused.store(true, Ordering::Release);
                self.pause_wq.wake_all();
                self.pause_wq.wait_until(|| !self.pause.load(Ordering::Acquire));
                self.paused.store(false, Ordering::Release);
                self.pause_wq.wake_all();
                continue;
            }
            let started = crate::time::now_ns();
            let woke = self.wake.wait_until_or_deadline(deadline, || {
                self.kicked.load(Ordering::Acquire) || virtio_net::BELL.rings() != seen
            });
            #[cfg(feature = "ktest")]
            if self.pause.load(Ordering::Acquire) {
                continue;
            }
            // Clear BEFORE the round: concurrent inline work/IRQs remain
            // visible at the next wait. B2 also rings after 16 bad RX entries.
            self.kicked.store(false, Ordering::Release);
            let silent_deadline = !woke && started < deadline;
            let PollResult { deadline: next, answered, before_poll, after_poll } =
                self.poll_once(&mut notifications, &mut shortfalls);
            if silent_deadline && before_poll == seen && after_poll == seen && answered {
                // The IRQ can still be in flight after the final sample. This
                // recovery observation must not make a healthy boot warn.
                virtio_net::BELL.note_missed_info(None);
            }
            seen = before_poll;
            deadline = next;
            let mut cursor = 0;
            while let Some(ns) = super::namespace::next(cursor) {
                cursor = ns.id();
                let next = ns.stack().poll_once(&mut notifications, &mut shortfalls).deadline;
                deadline = deadline.min(next);
            }
        }
    }
}

/// IRQs before publication only ring BELL; the first round observes them.
pub fn kick() {
    if let Some(stack) = NetStack::try_get() {
        stack.kick();
    }
}

fn seeds() -> Result<(u64, u64), crate::rng::NoSource> {
    Ok((crate::rng::u64()?, crate::rng::u64()?))
}

pub fn init() {
    match seeds() {
        Ok(seeds) => start(seeds),
        Err(why) => {
            log::info!(target: "net", "stack waiting for entropy: {why}");
            if !crate::rng::can_retry_seed() {
                STARTUP.store(Startup::Failed as u8, Ordering::Release);
                log::info!(target: "net", "stack disabled: no entropy source can answer later; raw diagnostics retained");
                return;
            }
            if sched::spawn("net-init", || {
                loop {
                    let _ = sched::sleep(1_000_000_000);
                    if let Ok(seeds) = seeds() {
                        start(seeds);
                        return;
                    }
                    if !crate::rng::can_retry_seed() {
                        STARTUP.store(Startup::Failed as u8, Ordering::Release);
                        log::info!(target: "net", "stack disabled: no entropy source can answer later; raw diagnostics retained");
                        return;
                    }
                }
            })
            .is_err()
            {
                STARTUP.store(Startup::Failed as u8, Ordering::Release);
                log::error!(target: "net", "cannot start entropy retry thread");
            }
        }
    }
}

fn eth_addrs<D: lumen_net::NetDevice>(stack: &Stack<D>) -> [Option<lumen_net::IpCidr>; 2] {
    core::array::from_fn(|i| stack.interface_addresses(IfaceId::Eth0).get(i).copied())
}

fn attach_eth_config<D: lumen_net::NetDevice>(
    stack: &mut Stack<D>,
    device: D,
    cfg: NetConfig,
    now: Instant,
    seed: u64,
) -> Result<EthState, NetError> {
    let (lumen_cfg, state) = match cfg {
        NetConfig::Off => return Ok(EthState::Off),
        NetConfig::Dhcp => (EthConfig::Dhcp, EthState::dhcp()),
        NetConfig::Static(static_cfg) => {
            (EthConfig::Static { addr: static_cfg.addr(), router: static_cfg.router() }, EthState::Static(static_cfg))
        }
    };
    stack.attach_eth(device, lumen_cfg, now, seed)?;
    Ok(state)
}

fn start((lo_seed, eth_seed): (u64, u64)) {
    let before = crate::mm::heap::stats().used;
    let result = (|| {
        let budget = super::socket_budget().ok_or(NetError::NoBufs)?;
        let net = boxed(NetStack::new(budget, lo_seed)?)?;
        Ok::<_, NetError>((net, reserved(NET_ENTRIES)?, reserved(2 * NET_ENTRIES)?))
    })();
    let (net, notifications, shortfalls) = match result {
        Ok(net) => net,
        Err(error) => {
            STARTUP.store(Startup::Failed as u8, Ordering::Release);
            log::error!(target: "net", "network fixed storage unavailable: {error:?}; raw diagnostics retained");
            return;
        }
    };
    // Deferred startup can overlap frees by other threads; this diagnostic
    // delta must never turn successful allocation into an overflow panic.
    let fixed_bytes = crate::mm::heap::stats().used.saturating_sub(before);
    log::info!(target: "net", "fixed boot storage {fixed_bytes} bytes (including worker vectors; excluding thread and NIC DMA)");
    let eth_config = config::from_cmdline();
    // The closure owns the stack and vectors. If spawn fails it is dropped,
    // leaving DEVICE untouched. Only the successfully spawned owner takes
    // the device and publishes the stack; init waits for that publication.
    if let Err(error) = sched::spawn("net", move || {
        net.lock().config = eth_config;
        let (eth_state, no_device) = match eth_config {
            NetConfig::Off => {
                let mut inner = net.lock();
                inner.eth = EthState::Off;
                (EthState::Off, None)
            }
            NetConfig::Dhcp | NetConfig::Static(_) => match virtio_net::take_device() {
                Some(device) => {
                    // attach_eth cannot fail here: this fresh stack owns both reserved
                    // sets, one IPv4 address fits (iface-max-addr-count-2), and an
                    // optional default route fits (iface-max-route-count-2).
                    let mut inner = net.lock();
                    let state = attach_eth_config(
                        &mut inner.stack,
                        EthDevice::Virtio(VirtioNet::new(device)),
                        eth_config,
                        now(),
                        eth_seed,
                    )
                    .expect("attach Ethernet");
                    inner.eth = state;
                    (state, None)
                }
                None => (EthState::NoDevice, Some(eth_config)),
            },
        };
        let net = Box::leak(net);
        assert!(STACK.compare_exchange(core::ptr::null_mut(), net, Ordering::Release, Ordering::Relaxed).is_ok());
        let net: &'static NetStack = net;
        log::info!(target: "net", "lo 127.0.0.1/8 ::1/128; socket sets {SET_STORAGE_BYTES} bytes; memory limit {}", net.budget.limit());
        eth_state.log_startup();
        if let Some(cfg) = no_device {
            config::log_no_device(cfg);
        }
        STARTUP.store(Startup::Up as u8, Ordering::Release);
        STARTED.wake_all();
        net.run(notifications, shortfalls);
    }) {
        STARTUP.store(Startup::Failed as u8, Ordering::Release);
        log::error!(target: "net", "cannot spawn net thread: {error:?}; raw diagnostics retained");
        return;
    }
    STARTED.wait_until(|| STARTUP.load(Ordering::Acquire) == Startup::Up as u8);
}

/// Snapshot diagnostics under inner; formatting and output may allocate and
/// take console locks, so they happen after the snapshot's guard is gone.
pub(super) fn command(net: &NetStack, ctx: &mut crate::shell::Ctx<'_>) {
    let mut ports = Vec::with_capacity(NET_ENTRIES);
    let (device, tap, sockets, entries, lo_addrs, eth_addrs, eth_router, eth_state) = {
        let mut inner = net.lock();
        let entries = inner.entries.iter().filter(|entry| entry.is_some()).count();
        let eth_state = inner.eth;
        let tap = tap::Snapshot::get(&inner);
        let stack = &mut inner.stack;
        for port in stack.time_wait_ports() {
            debug_assert!(ports.len() < ports.capacity());
            ports.push(port);
        }
        let lo_addrs = core::array::from_fn::<_, 2, _>(|i| stack.interface_addresses(IfaceId::Lo).get(i).copied());
        let eth_addrs = eth_addrs(stack);
        let eth_router = stack.eth_default_router();
        (
            stack.device_mut().and_then(EthDevice::virtio).map(|d| d.snapshot()),
            tap,
            stack.socket_count(),
            entries,
            lo_addrs,
            eth_addrs,
            eth_router,
            eth_state,
        )
    };
    if let Some(snapshot) = device {
        virtio_net::print_snapshot(ctx, snapshot);
        let _ = writeln!(ctx.out, "net: bad_leases={}", tap.bad);
    } else if eth_state != EthState::Off {
        let _ = writeln!(ctx.out, "net: {tap}");
    }
    let _ = write!(ctx.out, "net: lo");
    if lo_addrs.iter().all(Option::is_none) {
        let _ = write!(ctx.out, " unconfigured");
    }
    for address in lo_addrs.into_iter().flatten() {
        let _ = write!(ctx.out, " {address}");
    }
    let _ = writeln!(ctx.out);
    let _ = eth_state.format_status(eth_addrs, eth_router, &mut ctx.out);
    let _ = writeln!(
        ctx.out,
        "net: open sockets {entries}, transport slots {sockets}, refill failures {}, socket memory {}/{}",
        net.refill_failures.load(Ordering::Relaxed),
        net.budget.used(),
        net.budget.limit()
    );
    for (port, deadline) in ports {
        let _ = writeln!(ctx.out, "net: TIME-WAIT port {port} until {} us", deadline.total_micros());
    }
}

/// Standard flags for `lo` (`IFF_UP | IFF_LOOPBACK | IFF_RUNNING`).
const LO_FLAGS: i16 = (crate::linux::net::net_device_flags::IFF_UP as i16)
    | (crate::linux::net::net_device_flags::IFF_LOOPBACK as i16)
    | (crate::linux::net::net_device_flags::IFF_RUNNING as i16);

/// Base flags for `eth0` (`IFF_UP | IFF_BROADCAST | IFF_MULTICAST`), OR'd with
/// `IFF_RUNNING` when the link is up.
const ETH_BASE_FLAGS: i16 = (crate::linux::net::net_device_flags::IFF_UP as i16)
    | (crate::linux::net::net_device_flags::IFF_BROADCAST as i16)
    | (crate::linux::net::net_device_flags::IFF_MULTICAST as i16);

/// Snapshot of one network interface's Linux netdevice properties (`SIOCGIF*`).
#[derive(Debug, Clone, Copy)]
struct NetIfInfo {
    index: i32,
    name: &'static str,
    flags: i16,
    mtu: i32,
    arphrd: u16,
    mac: [u8; 6],
    ipv4: Option<lumen_net::Ipv4Cidr>,
}

fn first_ipv4(addrs: &[lumen_net::IpCidr]) -> Option<lumen_net::Ipv4Cidr> {
    addrs.iter().find_map(|cidr| match cidr {
        lumen_net::IpCidr::Ipv4(c) => Some(*c),
        lumen_net::IpCidr::Ipv6(_) => None,
    })
}

/// Snapshot Lumen's live interfaces (`lo` and optional `eth0`) without allocating
/// and without holding `NetStack::inner` after return.
///
/// When `NetStack` is initialized, `lo`'s IPv4 address comes strictly from the
/// stack (`None` if unconfigured, so `SIOCGIFADDR` returns `-EADDRNOTAVAIL`).
/// Only when `NetStack` has not initialized (e.g. no entropy) does `lo` fall
/// back to `127.0.0.1/8`.
fn list_interfaces(namespace: &super::namespace::NetNs) -> [Option<NetIfInfo>; 2] {
    use crate::linux::{ifreq, net::net_device_flags as iff};
    use lumen_net::{Ipv4Address, Ipv4Cidr, NetDevice as _};

    let (lo_ipv4, eth) = if NetStack::try_get().is_some() {
        let net = namespace.stack();
        let inner = net.lock();
        let lo_v4 = first_ipv4(inner.stack.interface_addresses(IfaceId::Lo));
        let eth_v4 = first_ipv4(inner.stack.interface_addresses(IfaceId::Eth0));
        let eth = inner.stack.device().map(|dev| {
            let info = dev.info();
            let mut flags = ETH_BASE_FLAGS;
            if info.link_up {
                flags |= iff::IFF_RUNNING as i16;
            }
            NetIfInfo {
                index: 2,
                name: "eth0",
                flags,
                mtu: i32::try_from(info.mtu).unwrap_or(i32::MAX),
                arphrd: ifreq::ARPHRD_ETHER,
                mac: info.mac,
                ipv4: eth_v4,
            }
        });
        (lo_v4, eth)
    } else {
        (Some(Ipv4Cidr::new(Ipv4Address::new(127, 0, 0, 1), 8)), None)
    };

    let lo = NetIfInfo {
        index: 1,
        name: "lo",
        flags: LO_FLAGS,
        mtu: LO_MTU as i32,
        arphrd: ifreq::ARPHRD_LOOPBACK,
        mac: [0; 6],
        ipv4: lo_ipv4,
    };

    [Some(lo), eth]
}

fn get_i32(buf: &[u8], off: usize) -> i32 {
    i32::from_le_bytes(buf[off..off + 4].try_into().expect("4 bytes"))
}

fn put_i32(buf: &mut [u8], off: usize, v: i32) {
    buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
}

fn put_i16(buf: &mut [u8], off: usize, v: i16) {
    buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
}

fn put_ifname(buf: &mut [u8], name: &str) {
    use crate::linux::ifreq;
    let slot = &mut buf[ifreq::IFREQ_NAME_OFFSET..ifreq::IFREQ_NAME_OFFSET + ifreq::IFNAMSIZ];
    slot.fill(0);
    let bytes = name.as_bytes();
    let len = bytes.len().min(ifreq::IFNAMSIZ - 1);
    slot[..len].copy_from_slice(&bytes[..len]);
}

fn write_sockaddr_in(dst: &mut [u8], addr: [u8; 4]) {
    use crate::linux::ifreq;
    dst[..ifreq::SOCKADDR_LEN].fill(0);
    dst[ifreq::SOCKADDR_FAMILY_OFFSET..ifreq::SOCKADDR_FAMILY_OFFSET + 2]
        .copy_from_slice(&(crate::linux::net::AF_INET as u16).to_le_bytes());
    dst[ifreq::SOCKADDR_IN_ADDR_OFFSET..ifreq::SOCKADDR_IN_ADDR_OFFSET + 4].copy_from_slice(&addr);
}

/// Pure encoder for single-interface `struct ifreq` read-only ioctls
/// (`SIOCGIFNAME`, `SIOCGIFINDEX`, `SIOCGIFFLAGS`, `SIOCGIFMTU`,
/// `SIOCGIFHWADDR` on every socket family; `SIOCGIFADDR`, `SIOCGIFNETMASK` on
/// `AF_INET` only per Linux v6.12 `inet_ioctl` -> `devinet_ioctl`).
fn handle_ifreq(
    cmd: u32,
    family: lumen_sockabi::Family,
    ifaces: &[NetIfInfo],
    raw: &mut [u8; crate::linux::ifreq::IFREQ_LEN],
) -> Result<(), u32> {
    use crate::linux::{errno, ifreq, ioctl};

    if matches!(cmd, ioctl::SIOCGIFADDR | ioctl::SIOCGIFNETMASK) && family != lumen_sockabi::Family::Inet {
        return Err(errno::ENOTTY);
    }

    if cmd == ioctl::SIOCGIFNAME {
        let index = get_i32(raw, ifreq::IFREQ_DATA_OFFSET);
        let iface = ifaces.iter().find(|i| i.index == index).ok_or(errno::ENODEV)?;
        put_ifname(raw, iface.name);
        return Ok(());
    }

    // Linux v6.12 `net/core/dev_ioctl.c` (`dev_ioctl`) and `net/ipv4/devinet.c`
    // (`devinet_ioctl`): clamp name to IFNAMSIZ - 1 bytes and strip any `:alias`
    // suffix to find the base device while preserving the caller's original
    // `ifr_name` in the reply. `dev_ioctl` requests (FLAGS/INDEX/MTU/HWADDR)
    // operate on the base device; `devinet_ioctl` (ADDR/NETMASK) then matches
    // the full `ifr_name` against `ifa_label`, returning `-EADDRNOTAVAIL` when
    // an alias suffix is present (Lumen has no alias labels).
    let name_slot = &mut raw[ifreq::IFREQ_NAME_OFFSET..ifreq::IFREQ_NAME_OFFSET + ifreq::IFNAMSIZ];
    name_slot[ifreq::IFNAMSIZ - 1] = 0;
    let name_end = name_slot.iter().position(|&b| b == 0).unwrap_or(ifreq::IFNAMSIZ - 1);
    let raw_name = &name_slot[..name_end];
    let has_alias = raw_name.contains(&b':');
    let lookup_name = raw_name.split(|&b| b == b':').next().unwrap_or(raw_name);
    let iface = ifaces.iter().find(|i| i.name.as_bytes() == lookup_name).ok_or(errno::ENODEV)?;

    let data = &mut raw[ifreq::IFREQ_DATA_OFFSET..];
    match cmd {
        ioctl::SIOCGIFINDEX => put_i32(data, 0, iface.index),
        ioctl::SIOCGIFFLAGS => put_i16(data, 0, iface.flags),
        ioctl::SIOCGIFMTU => put_i32(data, 0, iface.mtu),
        ioctl::SIOCGIFHWADDR => {
            data[..ifreq::SOCKADDR_LEN].fill(0);
            data[ifreq::SOCKADDR_FAMILY_OFFSET..ifreq::SOCKADDR_FAMILY_OFFSET + 2]
                .copy_from_slice(&iface.arphrd.to_le_bytes());
            data[ifreq::SOCKADDR_DATA_OFFSET..ifreq::SOCKADDR_DATA_OFFSET + 6].copy_from_slice(&iface.mac);
        }
        ioctl::SIOCGIFADDR => {
            if has_alias {
                return Err(errno::EADDRNOTAVAIL);
            }
            let cidr = iface.ipv4.ok_or(errno::EADDRNOTAVAIL)?;
            write_sockaddr_in(data, cidr.address().octets());
        }
        ioctl::SIOCGIFNETMASK => {
            if has_alias {
                return Err(errno::EADDRNOTAVAIL);
            }
            let cidr = iface.ipv4.ok_or(errno::EADDRNOTAVAIL)?;
            write_sockaddr_in(data, cidr.netmask().octets());
        }
        _ => return Err(errno::ENOTTY),
    }
    Ok(())
}

/// Pure encoder for `SIOCGIFCONF` (Linux v6.12 `net/core/dev_ioctl.c`
/// `dev_ifconf`): returns `(new_ifc_len, entries_written)` into `out`.
/// When `ifc_buf_null` is `true`, computes total byte length of all IPv4
/// interfaces without writing entries; when `ifc_len < IFREQ_LEN` (including
/// negative values), writes 0 entries and returns `ifc_len = 0`.
fn encode_ifconf(
    ifaces: &[NetIfInfo],
    ifc_len: i32,
    ifc_buf_null: bool,
    out: &mut [[u8; crate::linux::ifreq::IFREQ_LEN]],
) -> (i32, usize) {
    use crate::linux::ifreq;

    let v4_ifaces = ifaces.iter().filter_map(|iface| iface.ipv4.map(|cidr| (iface, cidr)));
    if ifc_buf_null {
        let total = (v4_ifaces.count() * ifreq::IFREQ_LEN) as i32;
        return (total, 0);
    }

    let max_entries = (usize::try_from(ifc_len).unwrap_or(0) / ifreq::IFREQ_LEN).min(out.len());
    let mut written = 0usize;
    for (iface, cidr) in v4_ifaces.take(max_entries) {
        let entry = &mut out[written];
        entry.fill(0);
        put_ifname(entry, iface.name);
        write_sockaddr_in(&mut entry[ifreq::IFREQ_DATA_OFFSET..], cidr.address().octets());
        written += 1;
    }
    ((written * ifreq::IFREQ_LEN) as i32, written)
}

fn gifconf_ioctl(arg: u64, namespace: &super::namespace::NetNs) -> Result<u64, u32> {
    use crate::linux::{errno, ifreq};
    use crate::user::{copy_from_user, copy_to_user};

    let mut raw = [0u8; ifreq::IFCONF_LEN];
    copy_from_user(&mut raw, arg).map_err(|_| errno::EFAULT)?;
    let ifc_len = get_i32(&raw, ifreq::IFCONF_LEN_OFFSET);
    let ifc_buf =
        u64::from_le_bytes(raw[ifreq::IFCONF_BUF_OFFSET..ifreq::IFCONF_BUF_OFFSET + 8].try_into().expect("8 bytes"));

    let slots = list_interfaces(namespace);
    let mut active = [slots[0].unwrap(); 2];
    let count = if let Some(eth) = slots[1] {
        active[1] = eth;
        2
    } else {
        1
    };

    let mut entries = [[0u8; ifreq::IFREQ_LEN]; 2];
    let (out_len, written) = encode_ifconf(&active[..count], ifc_len, ifc_buf == 0, &mut entries);
    for (i, entry) in entries[..written].iter().enumerate() {
        let dst = ifc_buf.checked_add((i * ifreq::IFREQ_LEN) as u64).ok_or(errno::EFAULT)?;
        copy_to_user(dst, entry).map_err(|_| errno::EFAULT)?;
    }
    // Linux v6.12 `dev_ifconf`: write back only the 4-byte `ifc_len` (`put_user`).
    let len_va = arg.checked_add(ifreq::IFCONF_LEN_OFFSET as u64).ok_or(errno::EFAULT)?;
    copy_to_user(len_va, &out_len.to_le_bytes()).map_err(|_| errno::EFAULT)?;
    Ok(0)
}

fn gifreq_ioctl(
    cmd: u32,
    family: lumen_sockabi::Family,
    arg: u64,
    namespace: &super::namespace::NetNs,
) -> Result<u64, u32> {
    use crate::linux::{errno, ifreq};
    use crate::user::{copy_from_user, copy_to_user};

    // Linux v6.12 `net/socket.c` `sock_do_ioctl`: copy `ifreq` from user
    // (`get_user_ifreq`) before family/command dispatch so a bad pointer
    // returns `-EFAULT` even when the request is `-ENOTTY` for this family.
    let mut raw = [0u8; ifreq::IFREQ_LEN];
    copy_from_user(&mut raw, arg).map_err(|_| errno::EFAULT)?;

    let slots = list_interfaces(namespace);
    let mut active = [slots[0].unwrap(); 2];
    let count = if let Some(eth) = slots[1] {
        active[1] = eth;
        2
    } else {
        1
    };

    handle_ifreq(cmd, family, &active[..count], &mut raw)?;
    copy_to_user(arg, &raw).map_err(|_| errno::EFAULT)?;
    Ok(0)
}

/// Handle Linux read-only netdevice `ioctl(2)` requests (Linux v6.12
/// `net/socket.c` `sock_ioctl` -> `dev_ioctl` / `dev_ifconf` / `inet_ioctl` ->
/// `devinet_ioctl`).
///
/// - Any socket family: `SIOCGIFNAME`, `SIOCGIFINDEX`, `SIOCGIFFLAGS`,
///   `SIOCGIFMTU`, `SIOCGIFHWADDR`, and `SIOCGIFCONF`.
/// - `AF_INET` sockets only: `SIOCGIFADDR` and `SIOCGIFNETMASK` (other families
///   return `-ENOTTY`, matching Linux).
///
/// Never holds `NetStack::inner` across user memory copies.
pub(crate) fn netdev_ioctl(
    cmd: u32,
    family: lumen_sockabi::Family,
    arg: u64,
    namespace: &super::namespace::NetNs,
) -> Result<u64, u32> {
    match cmd {
        crate::linux::ioctl::SIOCGIFCONF => gifconf_ioctl(arg, namespace),
        _ => gifreq_ioctl(cmd, family, arg, namespace),
    }
}

#[cfg(feature = "ktest")]
pub(super) struct DeviceTestGuard(Guard<'static>);
#[cfg(feature = "ktest")]
impl DeviceTestGuard {
    pub fn as_mut(&mut self) -> Option<&mut virtio_net::VirtioNetDevice> {
        self.0.stack.device_mut().and_then(EthDevice::virtio).map(|device| &mut device.device)
    }
}
#[cfg(feature = "ktest")]
pub(super) fn device_test_guard() -> Option<DeviceTestGuard> {
    NetStack::try_get().map(|net| DeviceTestGuard(net.lock()))
}
#[cfg(feature = "ktest")]
pub(crate) struct PausedWorker;
#[cfg(feature = "ktest")]
impl PausedWorker {
    /// Exercise one production worker round, including its notifications.
    pub(crate) fn poll_once(&self) {
        NetStack::get().poll_once(&mut Vec::with_capacity(NET_ENTRIES), &mut Vec::with_capacity(2 * NET_ENTRIES));
    }
    /// Parks the `net` polling thread outside `NetStack::inner` and suppresses
    /// inline loopback polling until dropped, allowing ktests to fill a
    /// loopback transport queue without racing either path.
    pub fn new() -> Self {
        Self::pause(true)
    }
    /// Parks only the `net` polling thread outside `NetStack::inner` while
    /// keeping inline loopback delivery enabled, allowing ktests to prove a
    /// loopback send delivers without the worker running a single round.
    pub fn worker_only() -> Self {
        Self::pause(false)
    }
    /// Re-enables inline loopback delivery while keeping the worker parked.
    pub fn enable_inline_lo(&self) {
        NetStack::get().suppress_inline_lo.store(false, Ordering::Release);
    }
    fn pause(suppress_inline_lo: bool) -> Self {
        let net = NetStack::get();
        assert!(!net.pause.swap(true, Ordering::SeqCst), "nested PausedWorker");
        net.suppress_inline_lo.store(suppress_inline_lo, Ordering::Release);
        net.kick();
        net.pause_wq.wait_until(|| net.paused.load(Ordering::Acquire));
        Self
    }
}
#[cfg(feature = "ktest")]
impl Drop for PausedWorker {
    fn drop(&mut self) {
        let net = NetStack::get();
        net.suppress_inline_lo.store(false, Ordering::Release);
        net.pause.store(false, Ordering::Release);
        net.pause_wq.wake_all();
        net.pause_wq.wait_until(|| !net.paused.load(Ordering::Acquire));
        net.kick();
    }
}

#[cfg(feature = "ktest")]
pub(crate) use test_support::FrozenClock;
#[cfg(feature = "ktest")]
pub(super) use test_support::resources_return_to;

#[cfg(feature = "ktest")]
mod test_support {
    use super::super::inet::Proto;
    use super::*;
    use lumen_net::{BindReq, ConnectPrep, IpAddress, IpEndpoint, Preps};
    use lumen_sockabi::Family;
    use lumen_vfs::{AccessMode, PollMask, PollWaker, Pollable};

    pub struct FrozenClock;
    impl FrozenClock {
        pub fn new() -> Self {
            let instant = now().total_micros() as u64;
            assert_eq!(TEST_NOW.swap(instant, Ordering::SeqCst), u64::MAX);
            Self
        }
        pub fn advance(&self, to: Instant) {
            TEST_NOW.store(to.total_micros() as u64, Ordering::SeqCst);
        }
    }
    impl Drop for FrozenClock {
        fn drop(&mut self) {
            TEST_NOW.store(u64::MAX, Ordering::SeqCst);
            NetStack::get().kick();
        }
    }
    pub fn family(v6: bool) -> Family {
        if v6 { Family::Inet6 } else { Family::Inet }
    }
    pub fn readiness(sock: &InetSocket) -> lumen_net::Readiness {
        sock.query(|s, id| s.readiness(id))
    }
    pub fn subscribe(sock: &InetSocket, waiter: &Arc<Waker>) -> Option<lumen_vfs::PollGuard> {
        let waker: Arc<dyn PollWaker> = waiter.clone();
        sock.poll(AccessMode::ReadWrite, Some(&waker)).1
    }
    pub fn resources() -> (usize, usize) {
        let net = NetStack::get();
        net.with(|s| (net.budget().used(), s.socket_count()))
    }
    pub fn resources_return_to(expected: (usize, usize)) {
        log::info!(target: "net-test", "waiting for released buffers and transport slots: {expected:?}");
        while resources() != expected {
            let _ = sched::sleep(1_000_000);
        }
    }
    pub struct Waker {
        pub sequence: AtomicU64,
        pub worker_wakes: AtomicUsize,
        pub caller_wakes: AtomicUsize,
        pub caller: u64,
        pub wait: WaitQueue,
    }
    impl Waker {
        pub fn new() -> Arc<Self> {
            Arc::new(Self {
                sequence: AtomicU64::new(0),
                worker_wakes: AtomicUsize::new(0),
                caller_wakes: AtomicUsize::new(0),
                caller: sched::running_id_here().unwrap().0,
                wait: WaitQueue::new(),
            })
        }
    }
    impl PollWaker for Waker {
        fn wake(&self, _ready: PollMask, _defer: &mut lumen_vfs::PollDefer) {
            assert!(!NetStack::get().held_by_me(), "readiness notified while holding NetStack::inner");
            if sched::running_id_here().unwrap().0 != self.caller {
                self.worker_wakes.fetch_add(1, Ordering::SeqCst);
            } else {
                self.caller_wakes.fetch_add(1, Ordering::SeqCst);
            }
            self.sequence.fetch_add(1, Ordering::SeqCst);
            self.wait.wake_all();
        }
    }
    pub fn wait(step: &str, sock: &InetSocket, mut ready: impl FnMut() -> bool) {
        let waiter = Waker::new();
        let _guard = subscribe(sock, &waiter);
        loop {
            let seen = waiter.sequence.load(Ordering::SeqCst);
            if ready() {
                return;
            }
            log::info!(target: "net-test", "waiting for {step}");
            waiter.wait.wait_until(|| waiter.sequence.load(Ordering::SeqCst) != seen);
        }
    }
    pub fn socket(v6: bool) -> Result<Arc<InetSocket>, &'static str> {
        InetSocket::new(family(v6), Proto::tcp()).map_err(|_| "open TCP")
    }
    pub fn address(v6: bool) -> IpAddress {
        if v6 { IpAddress::Ipv6(lumen_net::Ipv6Address::LOCALHOST) } else { IpAddress::v4(127, 0, 0, 1) }
    }
    pub fn listener(v6: bool) -> Result<Arc<InetSocket>, &'static str> {
        let sock = socket(v6)?;
        sock.with(|s, id| s.bind(id, BindReq { addr: Some(address(v6)), ..BindReq::default() }, Preps::None, now()))
            .map_err(|_| "bind listener")?;
        let mut pool = (0..4)
            .map(|_| prepare_tcp(NetStack::get().budget(), sock.buffer_sizes()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| "prepare pool")?
            .into_iter();
        let sizes = sock.buffer_sizes();
        sock.with(|s, id| s.listen(id, 3, sizes, &mut pool, now())).map_err(|_| "listen")?;
        Ok(sock)
    }
    pub fn connect(listener: &InetSocket, v6: bool) -> Result<Arc<InetSocket>, &'static str> {
        let sock = socket(v6)?;
        let endpoint = NetStack::get().with(|s| s.local_endpoint(listener.id())).ok_or("listener endpoint")?;
        let prep = prepare_tcp(NetStack::get().budget(), sock.buffer_sizes()).map_err(|_| "prepare client")?;
        crate::kassert_eq!(
            sock.with(|s, id| s.connect(id, endpoint, Some(ConnectPrep::Tcp(prep)), now())),
            Err(NetError::InProgress)
        );
        Ok(sock)
    }
    pub fn accept(listener: &InetSocket, v6: bool) -> Result<Arc<InetSocket>, &'static str> {
        wait("accept", listener, || readiness(listener).readable);
        let (id, _) = listener.with(|s, id| s.accept(id)).map_err(|_| "accept")?;
        Ok(InetSocket::from_id(
            id,
            family(v6),
            Proto::tcp(),
            listener.query(|s, id| s.listener_sizes(id)).ok_or("listener sizes")?,
        ))
    }
    pub fn echo(from: &InetSocket, to: &InetSocket, tag: u8) -> crate::ktest::TestResult {
        let mut sent = 0;
        let mut received = 0;
        let data: [u8; 4096] = core::array::from_fn(|i| (i as u8).wrapping_add(tag));
        let mut out = [0; 4096];
        while received < 65536 {
            if sent < 65536 {
                wait("send capacity", from, || readiness(from).writable);
                let n = from
                    .with(|s, id| s.send(id, &data[..(65536 - sent).min(data.len())], None, Preps::None, now()))
                    .map_err(|_| "send bytes")?;
                crate::kassert!(n != 0);
                sent += n;
            }
            wait("echo data", to, || readiness(to).readable);
            let n = to.with(|s, id| s.recv(id, &mut out, false)).map_err(|_| "receive bytes")?.copied;
            crate::kassert!(n != 0);
            for (i, byte) in out[..n].iter().enumerate() {
                crate::kassert_eq!(*byte, ((received + i) as u8).wrapping_add(tag));
            }
            received += n;
        }
        crate::kassert_eq!(sent, 65536);
        crate::kassert_eq!(received, 65536);
        Ok(())
    }
    pub fn endpoint() -> IpEndpoint {
        IpEndpoint::new(address(false), 9)
    }
}

crate::ktest!(
    fn loopback_tcp_echo_through_the_net_thread() {
        use test_support::*;
        resources_return_to((0, 0));
        let baseline = resources();
        for v6 in [false, true] {
            let listener = listener(v6)?;
            let client = connect(&listener, v6)?;
            let accepted = accept(&listener, v6)?;
            echo(&client, &accepted, 17)?;
            echo(&accepted, &client, 193)?;
        }
        resources_return_to(baseline);
        crate::kassert_eq!(resources(), baseline);
        Ok(())
    }
);

crate::ktest!(
    fn readiness_notifies_after_the_stack_lock() {
        use crate::{kassert, kassert_eq};
        use test_support::*;
        let net = NetStack::get();
        let listener = listener(false)?;
        let waiter = Waker::new();
        let listener_guard = subscribe(&listener, &waiter);
        // Positive control: held_by_me observes the actual acquiring thread.
        net.with(|_| {
            assert!(net.held_by_me());
        });
        kassert!(!net.held_by_me());
        let client = connect(&listener, false)?;
        let accepted = accept(&listener, false)?;
        log::info!(target: "net-test", "waiting for worker readiness notification");
        waiter.wait.wait_until(|| waiter.worker_wakes.load(Ordering::SeqCst) != 0);
        kassert!(waiter.sequence.load(Ordering::SeqCst) != 0);
        // Inline shutdown must notify in this caller after dropping inner too.
        let inline = Waker::new();
        let inline_guard = subscribe(&client, &inline);
        let before_query = inline.caller_wakes.load(Ordering::SeqCst);
        client.query(|s, id| s.readiness(id));
        kassert_eq!(inline.caller_wakes.load(Ordering::SeqCst), before_query);
        kassert_eq!(client.with(|s, id| s.shutdown(id, lumen_net::Shut::Wr, now())), Ok(false));
        kassert_eq!(inline.caller_wakes.load(Ordering::SeqCst), 1);
        wait("peer FIN", &accepted, || readiness(&accepted).rdhup);
        let before = inline.caller_wakes.load(Ordering::SeqCst);
        use crate::net::sock::SockOps;
        client.release();
        kassert!(!net.held_by_me());
        kassert_eq!(inline.caller_wakes.load(Ordering::SeqCst), before + 1);
        client.release();
        kassert_eq!(inline.caller_wakes.load(Ordering::SeqCst), before + 1);
        drop((listener_guard, inline_guard, accepted, client, listener));
        resources_return_to((0, 0));
        Ok(())
    }
);

crate::ktest!(
    fn listen_pool_refills_between_polls() {
        use crate::{kassert, kassert_eq};
        use test_support::*;
        resources_return_to((0, 0));
        let baseline = resources();
        let listener = listener(false)?;
        let mut accepted_count = 0;
        for _ in 0..3 {
            let clients = (0..4).map(|_| connect(&listener, false)).collect::<Result<Vec<_>, _>>()?;
            let accepted = (0..4).map(|_| accept(&listener, false)).collect::<Result<Vec<_>, _>>()?;
            accepted_count += accepted.len();
            for (client, child) in clients.iter().zip(&accepted) {
                wait("connect", client, || readiness(client).writable);
                kassert_eq!(NetStack::get().with(|s| s.take_error(client.id())), None);
                kassert_eq!(
                    NetStack::get().with(|s| s.remote_endpoint(child.id())),
                    NetStack::get().with(|s| s.local_endpoint(client.id()))
                );
            }
            kassert!(!NetStack::get().with(|s| s.readiness(listener.id()).readable));
        }
        kassert_eq!(accepted_count, 12);
        drop(listener);
        resources_return_to(baseline);
        kassert_eq!(resources(), baseline);
        Ok(())
    }
);

crate::ktest!(
    fn socket_limits_give_enobufs() {
        use crate::{kassert, kassert_eq};
        use lumen_net::{ConnectPrep, Family, Proto};
        static BUDGET: Budget = Budget::new(1024 * 1024);
        let net = NetStack::new(&BUDGET, 474).map_err(|_| "test stack")?;
        // Real transports consume eight 128-KiB preparations. The ninth fails
        // before installation, and preserves both the charge and slot count.
        for _ in 0..8 {
            let prep = prepare_tcp(net.budget(), BufSizes::default()).map_err(|_| "below memory cap")?;
            net.with(|s| -> crate::ktest::TestResult {
                let id = s.open(Family::V4, Proto::Tcp).map_err(|_| "open")?;
                kassert_eq!(
                    s.connect(id, test_support::endpoint(), Some(ConnectPrep::Tcp(prep)), now()),
                    Err(NetError::InProgress)
                );
                Ok(())
            })?;
        }
        kassert_eq!(BUDGET.used(), BUDGET.limit());
        let rejected = prepare_tcp(net.budget(), BufSizes::default()).err().ok_or("budget exceeded")?;
        kassert_eq!(rejected.to_errno(), Some(crate::linux::errno::ENOBUFS));
        kassert_eq!(BUDGET.used(), BUDGET.limit());
        kassert_eq!(net.with(|s| s.socket_count()), 8);
        drop(net);
        kassert_eq!(BUDGET.used(), 0);
        let net = NetStack::new(&BUDGET, 475).map_err(|_| "slot test stack")?;
        for i in 0..=NET_SOCKETS {
            // Tiny buffers reach the slot cap long before the memory cap.
            let prep = prepare_tcp(net.budget(), BufSizes { rx: 1, tx: 1 }).map_err(|_| "small prep")?;
            let result = net.with(|s| {
                let id = s.open(Family::V4, Proto::Tcp)?;
                s.connect(id, test_support::endpoint(), Some(ConnectPrep::Tcp(prep)), now())
            });
            if i < NET_SOCKETS {
                kassert_eq!(result, Err(NetError::InProgress));
            } else {
                kassert_eq!(result.err().and_then(NetError::to_errno), Some(crate::linux::errno::ENOBUFS));
            }
        }
        kassert_eq!(net.with(|s| s.socket_count()), NET_SOCKETS);
        kassert_eq!(BUDGET.used(), 2 * NET_SOCKETS);
        kassert!(BUDGET.used() < BUDGET.limit());
        drop(net);
        kassert_eq!(BUDGET.used(), 0);
        Ok(())
    }
);

crate::ktest!(
    fn recycled_socket_registration_preserves_the_new_generation() {
        use super::sock::SockOps;
        use crate::{kassert, kassert_eq};
        use test_support::*;
        let net = NetStack::get();
        let old = socket(false)?;
        let old_id = old.id();
        old.release();
        net.with(|s| {
            s.changed();
        });
        let new = socket(false)?;
        kassert_eq!(old_id.index(), new.id().index());
        kassert!(old_id != new.id());
        net.unregister(old_id);
        kassert!(!net.register_current(old_id, &old));
        net.refill_failed(old_id, NetError::NoBufs);
        let inner = net.lock();
        let entry = inner.entries[new.id().index()].as_ref().ok_or("lost new entry")?;
        kassert_eq!(entry.id, new.id());
        kassert!(!entry.warned);
        kassert_eq!(entry.sock.strong_count(), 1);
        drop(inner);
        drop((new, old));
        resources_return_to((0, 0));
        Ok(())
    }
);

crate::ktest!(
    fn refill_failures_warn_once_per_episode_and_recover() {
        use crate::{kassert, kassert_eq};
        use lumen_net::ConnectPrep;
        use test_support::*;
        resources_return_to((0, 0));
        let net = NetStack::get();
        let listener = listener(false)?;
        let listener_baseline = resources();
        let start = net.refill_failures.load(Ordering::SeqCst);
        let warning = alloc::format!("WARN  net: listener {:?}: pool refill failed:", listener.id());
        let mut log = alloc::vec![0; crate::klog::RING_BYTES];
        for episode in 1..=2 {
            let client = socket(false)?;
            let prep = prepare_tcp(net.budget(), client.buffer_sizes()).map_err(|_| "client prep")?;
            let held =
                net.budget().try_charge(net.budget().limit() - net.budget().used()).map_err(|_| "fill budget")?;
            let remote = listener.query(|s, id| s.local_endpoint(id)).ok_or("listener address")?;
            kassert_eq!(
                client.with(|s, id| s.connect(id, remote, Some(ConnectPrep::Tcp(prep)), now())),
                Err(NetError::InProgress)
            );
            let child = accept(&listener, false)?;
            log::info!(target: "net-test", "waiting for refill failure episode {episode}");
            loop {
                let (n, _) = crate::klog::copy_recent(&mut log);
                let text = core::str::from_utf8(&log[..n]).map_err(|_| "log UTF-8")?;
                if text.matches(&warning).count() == episode {
                    break;
                }
                let _ = sched::sleep(1_000_000);
            }
            let rounds = net.rounds.load(Ordering::SeqCst);
            log::info!(target: "net-test", "waiting for repeated failed refills");
            while net.rounds.load(Ordering::SeqCst) < rounds + 2 {
                let _ = sched::sleep(1_000_000);
            }
            kassert_eq!(net.refill_failures.load(Ordering::SeqCst), start + episode);
            let (n, _) = crate::klog::copy_recent(&mut log);
            kassert_eq!(core::str::from_utf8(&log[..n]).map_err(|_| "log UTF-8")?.matches(&warning).count(), episode);
            drop(held);
            net.kick();
            log::info!(target: "net-test", "waiting for successful refill after episode {episode}");
            loop {
                let inner = net.lock();
                let recovered = inner.entries[listener.id().index()].as_ref().is_some_and(|entry| !entry.warned)
                    && inner.stack.shortfalls().is_empty();
                drop(inner);
                if recovered {
                    break;
                }
                let _ = sched::sleep(1_000_000);
            }
            kassert!(net.budget().used() < net.budget().limit());
            drop((client, child));
            // A refund arriving after the next episode's try_charge(limit - used)
            // frees room, the refill succeeds and the episode's warning never appears.
            let start_rounds = net.rounds.load(Ordering::SeqCst);
            while resources() != listener_baseline {
                if net.rounds.load(Ordering::SeqCst).saturating_sub(start_rounds) >= 64 {
                    return Err("closed episode orphans did not refund within 64 poll rounds");
                }
                let _ = sched::sleep(1_000_000);
            }
        }
        drop(listener);
        resources_return_to((0, 0));
        Ok(())
    }
);

crate::ktest!(
    fn loopback_time_wait_expires_with_unusable_ethernet() {
        use crate::{kassert, kassert_eq};
        use test_support::*;
        resources_return_to((0, 0));
        let net = NetStack::get();
        // Freeze caller/worker time so a busy host cannot expire the
        // reservation before the failed-device phase observes it.
        let clock = FrozenClock::new();
        let listener = listener(false)?;
        let client = connect(&listener, false)?;
        let child = accept(&listener, false)?;
        let port = client.query(|s, id| s.local_endpoint(id)).ok_or("client port")?.port;
        client.with(|s, id| s.shutdown(id, lumen_net::Shut::Wr, now())).map_err(|_| "client FIN")?;
        wait("peer FIN before TIME-WAIT", &child, || readiness(&child).rdhup);
        drop((child, client, listener));
        resources_return_to((0, 0));
        let deadline = net
            .with(|s| s.time_wait_ports().find(|(p, _)| *p == port).map(|(_, until)| until))
            .ok_or("missing TIME-WAIT reservation")?;
        let _failed = virtio_net::FailedDevice::new()?;
        let rounds = net.rounds.load(Ordering::SeqCst);
        log::info!(target: "net-test", "waiting for a poll with failed Ethernet");
        while net.rounds.load(Ordering::SeqCst) == rounds {
            let _ = sched::sleep(1_000_000);
        }
        clock.advance(deadline);
        // No kick or synthetic interrupt: advancing this frozen clock does
        // not reschedule the real wait. The 100 ms idle cap must recheck it.
        log::info!(target: "net-test", "waiting for loopback TIME-WAIT expiry with failed Ethernet");
        while net.with(|s| s.time_wait_ports().any(|(p, _)| p == port)) {
            let _ = sched::sleep(10_000_000);
        }
        kassert!(net.rounds.load(Ordering::SeqCst) > rounds);
        kassert_eq!(resources(), (0, 0));
        Ok(())
    }
);

crate::ktest!(
    fn idle_wait_preserves_earlier_timers_and_bounds_silent_devices() {
        use crate::kassert_eq;
        // Deliberately unrelated clock origins: a frozen stack clock must
        // not turn a future timer into a past-due real-time busy loop.
        let now = 90_000_000_000;
        let time = Instant::from_secs(1);
        kassert_eq!(idle_deadline(now, time, None), now + IDLE_POLL_NS);
        kassert_eq!(idle_deadline(now, time, Some(Instant::from_millis(1001))), now + 1_000_000);
        kassert_eq!(idle_deadline(now, time, Some(Instant::from_secs(5))), now + IDLE_POLL_NS);
        kassert_eq!(idle_deadline(now, time, Some(Instant::ZERO)), now);
        kassert_eq!(idle_deadline(u64::MAX - 1, time, None), u64::MAX);
        Ok(())
    }
);

crate::ktest!(
    fn net_diagnostics_report_open_listener_and_memory() {
        use crate::shell::{Captured, Ctx};
        use crate::{kassert, kassert_eq};
        use test_support::*;
        resources_return_to((0, 0));
        let listener = listener(false)?;
        let net = NetStack::get();
        let mut out = Captured::default();
        let history = lumen_shell::History::new(1);
        command(net, &mut Ctx::new(&mut out, false, &history));
        if matches!(net.lock().stack.device(), Some(EthDevice::Virtio(_))) {
            let bad = net.with(|s| s.bad_leases());
            kassert!(out.text.contains(&alloc::format!("net: bad_leases={bad}\n")));
        }
        let used = net.budget().used();
        kassert!(used > 0);
        kassert_eq!(net.with(|s| s.socket_count()), 4);
        kassert!(out.text.contains(&alloc::format!(
            "net: open sockets 1, transport slots 4, refill failures {}, socket memory {}/{}",
            net.refill_failures.load(Ordering::Relaxed),
            used,
            net.budget().limit()
        )));
        drop(listener);
        resources_return_to((0, 0));
        Ok(())
    }
);

crate::ktest!(
    fn partial_listener_refill_keeps_the_failure_episode() {
        use crate::{kassert, kassert_eq};
        use lumen_net::{BindReq, Family, Preps, Proto};
        static BUDGET: Budget = Budget::new(1024 * 1024);
        let net = NetStack::new(&BUDGET, 501).map_err(|_| "test stack")?;
        let sizes = BufSizes { rx: 64, tx: 64 };
        let prep = prepare_tcp(&BUDGET, sizes).map_err(|_| "initial prep")?;
        let id = net
            .with(|s| {
                let id = s.open(Family::V4, Proto::Tcp)?;
                s.bind(
                    id,
                    BindReq { addr: Some(test_support::address(false)), ..BindReq::default() },
                    Preps::None,
                    now(),
                )?;
                s.listen(id, 0, sizes, &mut [prep].into_iter(), now())?;
                Ok::<_, NetError>(id)
            })
            .map_err(|_| "listen")?;
        // Reserve a two-slot target before consuming the pool through
        // connections. All mutations use real listener bookkeeping.
        let additional = prepare_tcp(&BUDGET, sizes).map_err(|_| "additional prep")?;
        net.with(|s| s.listen(id, 1, sizes, &mut [additional].into_iter(), now())).map_err(|_| "relisten")?;
        // With no kernel socket registered, install only the bookkeeping
        // entry needed by the warning latch; its generation is the live ID.
        net.lock().entries[id.index()] = Some(Entry { id, sock: Weak::new(), warned: true });
        // A live shortfall is produced by two real connections and accepts.
        let mut clients = Vec::new();
        for _ in 0..2 {
            let prep = prepare_tcp(&BUDGET, sizes).map_err(|_| "client prep")?;
            let client = net
                .with(|s| {
                    let client = s.open(Family::V4, Proto::Tcp)?;
                    let remote = s.local_endpoint(id).ok_or(NetError::Inval)?;
                    assert_eq!(
                        s.connect(client, remote, Some(lumen_net::ConnectPrep::Tcp(prep)), now()),
                        Err(NetError::InProgress)
                    );
                    Ok::<_, NetError>(client)
                })
                .map_err(|_| "client")?;
            clients.push(client);
        }
        for _ in 0..16 {
            net.with(|s| {
                let _ = s.poll_round(now());
            });
        }
        for _ in 0..2 {
            net.with(|s| s.accept(id)).map_err(|_| "accept")?;
        }
        kassert_eq!(net.with(|s| s.shortfalls().iter().map(|(_, _, n)| n).sum::<usize>()), 2);
        for remaining in [1, 0] {
            let prep = prepare_tcp(&BUDGET, sizes).map_err(|_| "refill prep")?;
            kassert_eq!(net.with(|s| s.refill(id, IfaceId::Lo, prep, now())), Ok(true));
            net.refill_succeeded(id);
            kassert_eq!(net.lock().entries[id.index()].as_ref().unwrap().warned, remaining != 0);
        }
        kassert!(net.with(|s| s.shortfalls().is_empty()));
        drop(net);
        kassert_eq!(BUDGET.used(), 0);
        Ok(())
    }
);

crate::ktest!(
    fn worker_deadline_selection_preserves_timers_for_every_device_state() {
        use crate::kassert_eq;
        let egress = Instant::from_secs(4);
        let timer = Instant::from_secs(6);
        for (usable, full, expected) in [
            (true, true, timer),   // usable but full
            (false, false, timer), // broken
            (false, true, timer),  // not ready
            (true, false, egress), // usable with a free TX slot
        ] {
            kassert_eq!(lumen_net::worker_deadline(usable, full, Some(egress), Some(timer)), Some(expected));
        }
        Ok(())
    }
);

crate::ktest!(
    fn static_eth_config_installs_stack_address_and_gateway() {
        use crate::kassert_eq;
        use alloc::string::String;
        use lumen_net::{ETH_FRAME_MAX, IpCidr, Ipv4Address, Ipv4Cidr, NetDevice, NetInfo, TxError};

        struct DummyNic;
        impl NetDevice for DummyNic {
            fn info(&self) -> NetInfo {
                NetInfo { mac: [2, 0, 0, 0, 0, 1], mtu: 1500, link_up: true }
            }
            fn tx_ready(&self) -> bool {
                true
            }
            fn receive(&mut self, _out: &mut [u8; ETH_FRAME_MAX]) -> Option<usize> {
                None
            }
            fn reclaim(&mut self) -> usize {
                0
            }
            fn transmit<R>(&mut self, len: usize, f: impl FnOnce(&mut [u8]) -> R) -> Result<R, TxError> {
                let mut scratch = [0u8; ETH_FRAME_MAX];
                Ok(f(&mut scratch[..len]))
            }
        }

        let cfg = config::parse_cmdline("lumen.net=10.0.2.20/24,gw=10.0.2.2,dns=10.0.2.3")
            .map_err(|_| "parse static config")?;
        let mut stack =
            Stack::try_new(Loopback::try_new(65535, 16).map_err(|_| "lo")?, now(), 475).map_err(|_| "stack")?;
        let eth_state = attach_eth_config(&mut stack, DummyNic, cfg, now(), 476).map_err(|_| "attach")?;

        let expected_cidr = Ipv4Cidr::new(Ipv4Address::new(10, 0, 2, 20), 24);
        let expected_gw = Ipv4Address::new(10, 0, 2, 2);
        kassert_eq!(stack.interface_addresses(IfaceId::Eth0), &[IpCidr::Ipv4(expected_cidr)]);
        kassert_eq!(stack.eth_default_router(), Some(expected_gw));

        let mut out = String::new();
        eth_state.format_status(eth_addrs(&stack), stack.eth_default_router(), &mut out).map_err(|_| "format")?;
        kassert_eq!(out, "net: eth0 static 10.0.2.20/24 router 10.0.2.2 dns 10.0.2.3\n");

        // format_status reflects the stack values passed in.
        stack.configure_eth(Some(Ipv4Cidr::new(Ipv4Address::new(10, 0, 2, 99), 24)), None).map_err(|_| "reconfig")?;
        out.clear();
        eth_state.format_status(eth_addrs(&stack), stack.eth_default_router(), &mut out).map_err(|_| "format")?;
        kassert_eq!(out, "net: eth0 static 10.0.2.99/24 router none dns 10.0.2.3\n");
        Ok(())
    }
);

crate::ktest!(
    fn inline_loopback_wakes_over_32_dirty_receivers() {
        use super::inet::Proto;
        use super::sock::{RecvIo, SendIo, SockOps, UserIovec, UserSpan};
        use super::tcp::ktest_support::loopback;
        use crate::linux::process;
        use crate::user::copy_to_user;
        use crate::{kassert, kassert_eq};
        use lumen_sockabi::{Family, OptVal, SockOpt, Timeout};
        use test_support::{Waker, subscribe};

        let res = process::in_test_process(|_| -> crate::ktest::TestResult {
            let tx_va = process::KTEST_USER_VA;
            let rx_va = process::KTEST_USER_VA + 4096;
            copy_to_user(tx_va, b"w").map_err(|_| "copy_to_user")?;

            // Open 70 small UDP sockets first so their SockIds sit ahead of the
            // target receivers in `Stack::dirty`.
            const DUMMIES: usize = 70;
            let mut dummies = Vec::new();
            for _ in 0..DUMMIES {
                let s = InetSocket::new(Family::Inet, Proto::Udp).map_err(|_| "open dummy")?;
                s.set_opt(SockOpt::RcvBuf, &OptVal::Int(2048)).map_err(|_| "rcvbuf")?;
                s.set_opt(SockOpt::SndBuf, &OptVal::Int(2048)).map_err(|_| "sndbuf")?;
                dummies.push(s);
            }

            // 1. Batch-2 inline drain (> 32, <= 64 dirty sockets): 35 dirty
            //    dummies ahead of `rx_b2` must still wake `rx_b2` inline while
            //    the worker is parked.
            let rx_b2 = InetSocket::new(Family::Inet, Proto::Udp).map_err(|_| "open rx_b2")?;
            rx_b2.set_opt(SockOpt::RcvBuf, &OptVal::Int(2048)).map_err(|_| "rx_b2 rcvbuf")?;
            rx_b2.set_opt(SockOpt::RcvTimeo, &OptVal::Timeout(Timeout::Immediate)).map_err(|_| "rx_b2 timeo")?;
            rx_b2.bind(&loopback(false, 0)).map_err(|_| "bind rx_b2")?;
            let dst_b2 = rx_b2.local_name().map_err(|_| "rx_b2 name")?;
            let tx = InetSocket::new(Family::Inet, Proto::Udp).map_err(|_| "open tx")?;
            tx.set_opt(SockOpt::SndBuf, &OptVal::Int(2048)).map_err(|_| "tx sndbuf")?;
            tx.bind(&loopback(false, 0)).map_err(|_| "bind tx")?;

            // Let any bind notifications settle before subscribing our Waker.
            let waker_b2 = Waker::new();
            let _guard_b2 = subscribe(&rx_b2, &waker_b2);
            let before_b2 = waker_b2.sequence.load(Ordering::SeqCst);

            let pause_b2 = PausedWorker::worker_only();
            for d in &dummies[..35] {
                d.set_opt(SockOpt::KeepAlive, &OptVal::Int(1)).map_err(|_| "touch dummy")?;
            }
            let send_spans = [UserSpan { base: tx_va, len: 1 }];
            let mut sio = SendIo {
                under_pipe_lock: false,
                iov: UserIovec::new(&send_spans),
                to: Some(dst_b2),
                named: true,
                rights: Vec::new(),
                creds: None,
                flags: 0,
                nonblock: false,
            };
            kassert_eq!(tx.send(&mut sio), Ok(1));
            kassert!(waker_b2.sequence.load(Ordering::SeqCst) > before_b2);
            let recv_spans = [UserSpan { base: rx_va, len: 4 }];
            let mut rio = RecvIo { iov: UserIovec::new(&recv_spans), flags: 0, nonblock: false };
            kassert_eq!(rx_b2.recv(&mut rio).map_err(|_| "rx_b2 immediate recv")?.bytes, 1);
            drop(pause_b2);

            // 2. Overflow past 2 inline batches (> 64 dirty sockets): 70 dirty
            //    dummies ahead of `rx_ov` leave `rx_ov` for the worker after
            //    2 batches (64 sockets) + kick; resuming the worker wakes it.
            let rx_ov = InetSocket::new(Family::Inet, Proto::Udp).map_err(|_| "open rx_ov")?;
            rx_ov.set_opt(SockOpt::RcvBuf, &OptVal::Int(2048)).map_err(|_| "rx_ov rcvbuf")?;
            rx_ov.set_opt(SockOpt::RcvTimeo, &OptVal::Timeout(Timeout::Immediate)).map_err(|_| "rx_ov timeo")?;
            rx_ov.bind(&loopback(false, 0)).map_err(|_| "bind rx_ov")?;
            let dst_ov = rx_ov.local_name().map_err(|_| "rx_ov name")?;
            let waker_ov = Waker::new();
            let _guard_ov = subscribe(&rx_ov, &waker_ov);
            let before_ov = waker_ov.sequence.load(Ordering::SeqCst);

            let pause_ov = PausedWorker::worker_only();
            for d in &dummies {
                d.set_opt(SockOpt::KeepAlive, &OptVal::Int(0)).map_err(|_| "touch dummy 2")?;
            }
            let mut sio2 = SendIo {
                under_pipe_lock: false,
                iov: UserIovec::new(&send_spans),
                to: Some(dst_ov),
                named: true,
                rights: Vec::new(),
                creds: None,
                flags: 0,
                nonblock: false,
            };
            kassert_eq!(tx.send(&mut sio2), Ok(1));
            // Datagram is already queued inline; resuming the worker delivers
            // the remaining notification from `changed()`.
            drop(pause_ov);
            waker_ov.wait.wait_until(|| waker_ov.sequence.load(Ordering::SeqCst) > before_ov);
            let mut rio2 = RecvIo { iov: UserIovec::new(&recv_spans), flags: 0, nonblock: false };
            kassert_eq!(rx_ov.recv(&mut rio2).map_err(|_| "rx_ov immediate recv")?.bytes, 1);

            // 3. 36 distinct loopback receivers (> 32) all receive and wake.
            let mut receivers = Vec::new();
            let mut wakers = Vec::new();
            let mut guards = Vec::new();
            let mut baselines = Vec::new();
            let mut dsts = Vec::new();
            for _ in 0..36 {
                let r = InetSocket::new(Family::Inet, Proto::Udp).map_err(|_| "open rx")?;
                r.set_opt(SockOpt::RcvBuf, &OptVal::Int(2048)).map_err(|_| "rx rcvbuf")?;
                r.set_opt(SockOpt::RcvTimeo, &OptVal::Timeout(Timeout::Immediate)).map_err(|_| "rx timeo")?;
                r.bind(&loopback(false, 0)).map_err(|_| "bind rx")?;
                let dst = r.local_name().map_err(|_| "rx name")?;
                let w = Waker::new();
                let g = subscribe(&r, &w);
                baselines.push(w.sequence.load(Ordering::SeqCst));
                receivers.push(r);
                wakers.push(w);
                guards.push(g);
                dsts.push(dst);
            }
            let pause_all = PausedWorker::worker_only();
            for dst in dsts {
                let mut s_io = SendIo {
                    under_pipe_lock: false,
                    iov: UserIovec::new(&send_spans),
                    to: Some(dst),
                    named: true,
                    rights: Vec::new(),
                    creds: None,
                    flags: 0,
                    nonblock: false,
                };
                kassert_eq!(tx.send(&mut s_io), Ok(1));
            }
            drop(pause_all);
            for (i, r) in receivers.iter().enumerate() {
                wakers[i].wait.wait_until(|| wakers[i].sequence.load(Ordering::SeqCst) > baselines[i]);
                let mut r_io = RecvIo { iov: UserIovec::new(&recv_spans), flags: 0, nonblock: false };
                kassert_eq!(r.recv(&mut r_io).map_err(|_| "receiver recv")?.bytes, 1);
            }
            drop(guards);
            Ok(())
        })?;
        resources_return_to((0, 0));
        res
    }
);

crate::ktest!(
    fn simultaneous_tcp_close_releases_budget_while_keeping_time_wait() {
        use crate::{kassert, kassert_eq};
        use lumen_net::{BindReq, ConnectPrep, Duration, Family, Preps, Proto};

        static BUDGET: Budget = Budget::new(1024 * 1024);
        let net = NetStack::new(&BUDGET, 559).map_err(|_| "test stack")?;
        // 128 KiB per socket: 1 MiB fits 3 pairs plus the listener's pool slot (7 of 8 slots).
        let sizes = BufSizes::default();
        let t = Instant::from_secs(1);
        let baseline = BUDGET.used();
        kassert_eq!(baseline, 0);

        let drain = |at: Instant| -> crate::ktest::TestResult {
            for _ in 0..32 {
                if !net.with(|s| s.poll_round(at).more) {
                    return Ok(());
                }
            }
            Err("loopback did not settle within 32 poll rounds")
        };

        let open_pair = |family: Family,
                         listener: SockId,
                         remote: lumen_net::IpEndpoint|
         -> Result<(SockId, SockId), &'static str> {
            let c_prep = prepare_tcp(&BUDGET, sizes).map_err(|_| "client prep")?;
            let (client, res) = net
                .with(|s| {
                    let id = s.open(family, Proto::Tcp)?;
                    let res = s.connect(id, remote, Some(ConnectPrep::Tcp(c_prep)), t);
                    Ok::<_, NetError>((id, res))
                })
                .map_err(|_| "open client")?;
            kassert_eq!(res, Err(NetError::InProgress));
            drain(t)?;
            let (server, _) = net.with(|s| s.accept(listener)).map_err(|_| "accept")?;
            Ok((client, server))
        };

        for v6 in [false, true] {
            let family = if v6 { Family::V6 } else { Family::V4 };
            let listener = net
                .with(|s| {
                    let id = s.open(family, Proto::Tcp)?;
                    s.bind(
                        id,
                        BindReq { addr: Some(test_support::address(v6)), ..BindReq::default() },
                        Preps::None,
                        t,
                    )?;
                    Ok::<_, NetError>(id)
                })
                .map_err(|_| "bind listener")?;
            let prep = prepare_tcp(&BUDGET, sizes).map_err(|_| "listener prep")?;
            net.with(|s| s.listen(listener, 0, sizes, &mut [prep].into_iter(), t)).map_err(|_| "listen")?;
            let remote = net.with(|s| s.local_endpoint(listener)).ok_or("listener endpoint")?;

            // 8 simultaneous closes per family (16 pairs total = 4 MiB > 1 MiB
            // budget if closed sockets retained their buffers during TIME-WAIT).
            for _ in 0..8 {
                let (client, server) = open_pair(family, listener, remote)?;
                let client_port = net.with(|s| s.local_endpoint(client)).ok_or("client port")?.port;
                // Close both sides before polling so both traverse FinWait1 -> Closing -> TimeWait.
                net.with(|s| {
                    s.close(client, false, t);
                    s.close(server, false, t);
                });
                drain(t)?;
                kassert_eq!(BUDGET.used(), baseline);
                kassert_eq!(net.with(|s| s.socket_count()), 0);
                kassert!(net.with(|s| s.time_wait_ports().any(|(p, _)| p == client_port)));
                let refill_prep = prepare_tcp(&BUDGET, sizes).map_err(|_| "refill prep")?;
                kassert_eq!(net.with(|s| s.refill(listener, IfaceId::Lo, refill_prep, t)), Ok(true));
            }

            // A fresh connect must succeed after exceeding the budget's nominal
            // connection capacity at the same frozen Instant.
            let (final_client, final_server) = open_pair(family, listener, remote)?;
            net.with(|s| {
                s.close(final_client, false, t);
                s.close(final_server, false, t);
                s.close(listener, false, t);
            });
            drain(t)?;
            kassert_eq!(BUDGET.used(), baseline);
            kassert_eq!(net.with(|s| s.socket_count()), 0);
        }

        // TIME-WAIT reservations held during the churn expire once 10 s pass.
        kassert!(net.with(|s| s.time_wait_ports().next().is_some()));
        drain(t + Duration::from_secs(10))?;
        kassert!(net.with(|s| s.time_wait_ports().next().is_none()));
        drop(net);
        kassert_eq!(BUDGET.used(), baseline);
        Ok(())
    }
);

crate::ktest!(
    fn netdevice_ioctls_query_interfaces_and_validate_errors() {
        use crate::linux::{errno, general, ifreq, ioctl, net, process};
        use crate::net::sock::ktest_support::{neg, read_fd_pair, syscall};
        use crate::user::{copy_from_user, copy_to_user};
        use crate::{kassert, kassert_eq};

        process::in_test_process(|_| -> crate::ktest::TestResult {
            let base = process::KTEST_USER_VA;
            let ifr_va = base + 64;
            let conf_va = base + 256;
            let list_va = base + 512;
            let pipe_va = base + 1024;

            let unix_fd =
                syscall(general::__NR_socket, [u64::from(net::AF_UNIX), u64::from(net::SOCK_STREAM), 0, 0, 0, 0]);
            kassert!(i64::from_ne_bytes(unix_fd.to_ne_bytes()) >= 0);
            let inet_fd =
                syscall(general::__NR_socket, [u64::from(net::AF_INET), u64::from(net::SOCK_DGRAM), 0, 0, 0, 0]);
            kassert!(i64::from_ne_bytes(inet_fd.to_ne_bytes()) >= 0);
            kassert_eq!(syscall(general::__NR_pipe2, [pipe_va, 0, 0, 0, 0, 0]), 0);
            let (pipe_r, pipe_w) = read_fd_pair(pipe_va)?;

            // Seed ifreq with 0xAA so zeroed regions (name tails, sockaddr padding) are verified.
            let write_ifr_name_seeded = |name: &[u8]| -> Result<(), &'static str> {
                let mut raw = [0xAAu8; ifreq::IFREQ_LEN];
                raw[ifreq::IFREQ_NAME_OFFSET..ifreq::IFREQ_NAME_OFFSET + name.len()].copy_from_slice(name);
                raw[ifreq::IFREQ_NAME_OFFSET + name.len()] = 0;
                copy_to_user(ifr_va, &raw).map_err(|_| "write ifreq")
            };
            let read_ifr = || -> Result<[u8; ifreq::IFREQ_LEN], &'static str> {
                let mut raw = [0u8; ifreq::IFREQ_LEN];
                copy_from_user(&mut raw, ifr_va).map_err(|_| "read ifreq")?;
                Ok(raw)
            };

            // SIOCGIFINDEX on both AF_UNIX and AF_INET sockets.
            for fd in [unix_fd, inet_fd] {
                write_ifr_name_seeded(b"lo")?;
                kassert_eq!(syscall(general::__NR_ioctl, [fd, u64::from(ioctl::SIOCGIFINDEX), ifr_va, 0, 0, 0]), 0);
                let out = read_ifr()?;
                kassert_eq!(get_i32(&out, ifreq::IFREQ_DATA_OFFSET), 1);
            }

            // SIOCGIFNAME for index 1 -> "lo" with entire remaining name slot zeroed.
            let mut idx_req = [0xAAu8; ifreq::IFREQ_LEN];
            put_i32(&mut idx_req, ifreq::IFREQ_DATA_OFFSET, 1);
            copy_to_user(ifr_va, &idx_req).map_err(|_| "write ifindex")?;
            kassert_eq!(syscall(general::__NR_ioctl, [unix_fd, u64::from(ioctl::SIOCGIFNAME), ifr_va, 0, 0, 0]), 0);
            let out = read_ifr()?;
            kassert_eq!(&out[0..2], b"lo");
            kassert_eq!(&out[2..ifreq::IFNAMSIZ], &[0u8; ifreq::IFNAMSIZ - 2]);

            // SIOCGIFFLAGS for "lo" and `:alias` suffix "lo:0" (preserves original name;
            // literal 0x49 = IFF_UP | IFF_LOOPBACK | IFF_RUNNING).
            write_ifr_name_seeded(b"lo")?;
            kassert_eq!(syscall(general::__NR_ioctl, [unix_fd, u64::from(ioctl::SIOCGIFFLAGS), ifr_va, 0, 0, 0]), 0);
            let out = read_ifr()?;
            kassert_eq!(i16::from_le_bytes(out[16..18].try_into().unwrap()), 0x49);

            write_ifr_name_seeded(b"lo:0")?;
            kassert_eq!(syscall(general::__NR_ioctl, [unix_fd, u64::from(ioctl::SIOCGIFFLAGS), ifr_va, 0, 0, 0]), 0);
            let out = read_ifr()?;
            kassert_eq!(&out[0..5], b"lo:0\0");
            kassert_eq!(i16::from_le_bytes(out[16..18].try_into().unwrap()), 0x49);

            // SIOCGIFMTU for "lo" (assert literal 65535, Lumen's loopback MTU).
            write_ifr_name_seeded(b"lo")?;
            kassert_eq!(syscall(general::__NR_ioctl, [unix_fd, u64::from(ioctl::SIOCGIFMTU), ifr_va, 0, 0, 0]), 0);
            let out = read_ifr()?;
            kassert_eq!(get_i32(&out, ifreq::IFREQ_DATA_OFFSET), 65535);

            // SIOCGIFHWADDR for "lo" (ARPHRD_LOOPBACK, 6 zero MAC bytes, remaining 8 sa_data bytes zeroed).
            write_ifr_name_seeded(b"lo")?;
            kassert_eq!(syscall(general::__NR_ioctl, [unix_fd, u64::from(ioctl::SIOCGIFHWADDR), ifr_va, 0, 0, 0]), 0);
            let out = read_ifr()?;
            let hw = &out[ifreq::IFREQ_DATA_OFFSET..ifreq::IFREQ_DATA_OFFSET + ifreq::SOCKADDR_LEN];
            kassert_eq!(u16::from_le_bytes(hw[0..2].try_into().unwrap()), ifreq::ARPHRD_LOOPBACK);
            kassert_eq!(&hw[2..16], &[0u8; 14]);

            // SIOCGIFADDR and SIOCGIFNETMASK: AF_INET only (AF_UNIX with bad pointer -> EFAULT
            // per Linux sock_do_ioctl's get_user_ifreq-first order; with valid pointer -> ENOTTY).
            kassert_eq!(
                syscall(general::__NR_ioctl, [unix_fd, u64::from(ioctl::SIOCGIFADDR), 0, 0, 0, 0]),
                neg(errno::EFAULT)
            );
            kassert_eq!(
                syscall(general::__NR_ioctl, [unix_fd, u64::from(ioctl::SIOCGIFNETMASK), 0, 0, 0, 0]),
                neg(errno::EFAULT)
            );
            write_ifr_name_seeded(b"lo")?;
            kassert_eq!(
                syscall(general::__NR_ioctl, [unix_fd, u64::from(ioctl::SIOCGIFADDR), ifr_va, 0, 0, 0]),
                neg(errno::ENOTTY)
            );
            kassert_eq!(
                syscall(general::__NR_ioctl, [unix_fd, u64::from(ioctl::SIOCGIFNETMASK), ifr_va, 0, 0, 0]),
                neg(errno::ENOTTY)
            );

            write_ifr_name_seeded(b"lo")?;
            kassert_eq!(syscall(general::__NR_ioctl, [inet_fd, u64::from(ioctl::SIOCGIFADDR), ifr_va, 0, 0, 0]), 0);
            let out = read_ifr()?;
            let sin = &out[ifreq::IFREQ_DATA_OFFSET..ifreq::IFREQ_DATA_OFFSET + ifreq::SOCKADDR_LEN];
            kassert_eq!(u16::from_le_bytes(sin[0..2].try_into().unwrap()), net::AF_INET as u16);
            kassert_eq!(&sin[2..4], &[0u8; 2]);
            kassert_eq!(&sin[4..8], &[127, 0, 0, 1]);
            kassert_eq!(&sin[8..16], &[0u8; 8]);

            write_ifr_name_seeded(b"lo")?;
            kassert_eq!(syscall(general::__NR_ioctl, [inet_fd, u64::from(ioctl::SIOCGIFNETMASK), ifr_va, 0, 0, 0]), 0);
            let out = read_ifr()?;
            let mask = &out[ifreq::IFREQ_DATA_OFFSET..ifreq::IFREQ_DATA_OFFSET + ifreq::SOCKADDR_LEN];
            kassert_eq!(u16::from_le_bytes(mask[0..2].try_into().unwrap()), net::AF_INET as u16);
            kassert_eq!(&mask[2..4], &[0u8; 2]);
            kassert_eq!(&mask[4..8], &[255, 0, 0, 0]);
            kassert_eq!(&mask[8..16], &[0u8; 8]);

            // SIOCGIFCONF: NULL buf queries required length while preserving padding/pointer bytes;
            // short or negative ifc_len returns 0 with ifc_len = 0 and buffer untouched;
            // full buffer returns "lo" with 127.0.0.1; bad nested buf -> EFAULT.
            let mut conf = [0x55u8; ifreq::IFCONF_LEN];
            put_i32(&mut conf, ifreq::IFCONF_LEN_OFFSET, 0);
            conf[ifreq::IFCONF_BUF_OFFSET..ifreq::IFCONF_BUF_OFFSET + 8].copy_from_slice(&0u64.to_le_bytes());
            copy_to_user(conf_va, &conf).map_err(|_| "write ifconf null")?;
            kassert_eq!(syscall(general::__NR_ioctl, [unix_fd, u64::from(ioctl::SIOCGIFCONF), conf_va, 0, 0, 0]), 0);
            copy_from_user(&mut conf, conf_va).map_err(|_| "read ifconf null")?;
            let total_len = get_i32(&conf, ifreq::IFCONF_LEN_OFFSET);
            kassert!(total_len >= ifreq::IFREQ_LEN as i32 && total_len % (ifreq::IFREQ_LEN as i32) == 0);
            // Padding bytes 4..8 stay untouched because only the 4-byte ifc_len is written back.
            kassert_eq!(&conf[4..8], &[0x55u8; 4]);

            // One byte short of one ifreq -> 0 bytes written, buffer untouched.
            let sentinel = [0xAAu8; ifreq::IFREQ_LEN];
            copy_to_user(list_va, &sentinel).map_err(|_| "write sentinel")?;
            put_i32(&mut conf, ifreq::IFCONF_LEN_OFFSET, (ifreq::IFREQ_LEN - 1) as i32);
            conf[ifreq::IFCONF_BUF_OFFSET..ifreq::IFCONF_BUF_OFFSET + 8].copy_from_slice(&list_va.to_le_bytes());
            copy_to_user(conf_va, &conf).map_err(|_| "write ifconf short")?;
            kassert_eq!(syscall(general::__NR_ioctl, [unix_fd, u64::from(ioctl::SIOCGIFCONF), conf_va, 0, 0, 0]), 0);
            copy_from_user(&mut conf, conf_va).map_err(|_| "read ifconf short")?;
            kassert_eq!(get_i32(&conf, ifreq::IFCONF_LEN_OFFSET), 0);
            let mut after_short = [0u8; ifreq::IFREQ_LEN];
            copy_from_user(&mut after_short, list_va).map_err(|_| "read sentinel")?;
            kassert_eq!(after_short, sentinel);

            // Negative ifc_len with non-null buffer -> succeeds with ifc_len = 0 (Linux dev_ifconf).
            put_i32(&mut conf, ifreq::IFCONF_LEN_OFFSET, -1);
            conf[ifreq::IFCONF_BUF_OFFSET..ifreq::IFCONF_BUF_OFFSET + 8].copy_from_slice(&list_va.to_le_bytes());
            copy_to_user(conf_va, &conf).map_err(|_| "write ifconf neg")?;
            kassert_eq!(syscall(general::__NR_ioctl, [unix_fd, u64::from(ioctl::SIOCGIFCONF), conf_va, 0, 0, 0]), 0);
            copy_from_user(&mut conf, conf_va).map_err(|_| "read ifconf neg")?;
            kassert_eq!(get_i32(&conf, ifreq::IFCONF_LEN_OFFSET), 0);
            copy_from_user(&mut after_short, list_va).map_err(|_| "read sentinel neg")?;
            kassert_eq!(after_short, sentinel);

            // Full buffer returns lo (and eth0 if configured).
            put_i32(&mut conf, ifreq::IFCONF_LEN_OFFSET, (4 * ifreq::IFREQ_LEN) as i32);
            conf[ifreq::IFCONF_BUF_OFFSET..ifreq::IFCONF_BUF_OFFSET + 8].copy_from_slice(&list_va.to_le_bytes());
            copy_to_user(conf_va, &conf).map_err(|_| "write ifconf full")?;
            kassert_eq!(syscall(general::__NR_ioctl, [unix_fd, u64::from(ioctl::SIOCGIFCONF), conf_va, 0, 0, 0]), 0);
            copy_from_user(&mut conf, conf_va).map_err(|_| "read ifconf full")?;
            kassert_eq!(get_i32(&conf, ifreq::IFCONF_LEN_OFFSET), total_len);
            let mut first = [0u8; ifreq::IFREQ_LEN];
            copy_from_user(&mut first, list_va).map_err(|_| "read first entry")?;
            kassert_eq!(&first[0..3], b"lo\0");
            kassert_eq!(u16::from_le_bytes(first[16..18].try_into().unwrap()), net::AF_INET as u16);
            kassert_eq!(&first[20..24], &[127, 0, 0, 1]);

            // Bad nested ifc_buf pointer -> EFAULT.
            put_i32(&mut conf, ifreq::IFCONF_LEN_OFFSET, ifreq::IFREQ_LEN as i32);
            conf[ifreq::IFCONF_BUF_OFFSET..ifreq::IFCONF_BUF_OFFSET + 8].copy_from_slice(&0x1000u64.to_le_bytes());
            copy_to_user(conf_va, &conf).map_err(|_| "write ifconf bad buf")?;
            kassert_eq!(
                syscall(general::__NR_ioctl, [unix_fd, u64::from(ioctl::SIOCGIFCONF), conf_va, 0, 0, 0]),
                neg(errno::EFAULT)
            );

            // Unknown name / index -> ENODEV.
            for (fd, cmd) in [
                (unix_fd, ioctl::SIOCGIFINDEX),
                (unix_fd, ioctl::SIOCGIFFLAGS),
                (unix_fd, ioctl::SIOCGIFMTU),
                (unix_fd, ioctl::SIOCGIFHWADDR),
                (inet_fd, ioctl::SIOCGIFADDR),
                (inet_fd, ioctl::SIOCGIFNETMASK),
            ] {
                write_ifr_name_seeded(b"no_such0")?;
                kassert_eq!(syscall(general::__NR_ioctl, [fd, u64::from(cmd), ifr_va, 0, 0, 0]), neg(errno::ENODEV));
            }
            let mut bad_idx = [0u8; ifreq::IFREQ_LEN];
            put_i32(&mut bad_idx, ifreq::IFREQ_DATA_OFFSET, 99);
            copy_to_user(ifr_va, &bad_idx).map_err(|_| "write bad ifindex")?;
            kassert_eq!(
                syscall(general::__NR_ioctl, [unix_fd, u64::from(ioctl::SIOCGIFNAME), ifr_va, 0, 0, 0]),
                neg(errno::ENODEV)
            );

            // Bad pointer -> EFAULT on every supported netdevice ioctl.
            for (fd, cmd) in [
                (unix_fd, ioctl::SIOCGIFNAME),
                (unix_fd, ioctl::SIOCGIFINDEX),
                (unix_fd, ioctl::SIOCGIFFLAGS),
                (unix_fd, ioctl::SIOCGIFMTU),
                (unix_fd, ioctl::SIOCGIFHWADDR),
                (inet_fd, ioctl::SIOCGIFADDR),
                (inet_fd, ioctl::SIOCGIFNETMASK),
                (unix_fd, ioctl::SIOCGIFCONF),
            ] {
                kassert_eq!(syscall(general::__NR_ioctl, [fd, u64::from(cmd), 0, 0, 0, 0]), neg(errno::EFAULT));
            }

            // Non-socket descriptor -> ENOTTY.
            write_ifr_name_seeded(b"lo")?;
            kassert_eq!(
                syscall(general::__NR_ioctl, [pipe_r, u64::from(ioctl::SIOCGIFINDEX), ifr_va, 0, 0, 0]),
                neg(errno::ENOTTY)
            );
            kassert_eq!(
                syscall(general::__NR_ioctl, [pipe_r, u64::from(ioctl::SIOCGIFCONF), conf_va, 0, 0, 0]),
                neg(errno::ENOTTY)
            );

            kassert_eq!(syscall(general::__NR_close, [unix_fd, 0, 0, 0, 0, 0]), 0);
            kassert_eq!(syscall(general::__NR_close, [inet_fd, 0, 0, 0, 0, 0]), 0);
            kassert_eq!(syscall(general::__NR_close, [pipe_r, 0, 0, 0, 0, 0]), 0);
            kassert_eq!(syscall(general::__NR_close, [pipe_w, 0, 0, 0, 0, 0]), 0);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn netdevice_ioctl_encoder_handles_eth0_netmasks_and_ifconf_truncation() {
        use crate::kassert_eq;
        use crate::linux::{errno, ifreq, ioctl, net, net::net_device_flags as iff};
        use lumen_net::{Ipv4Address, Ipv4Cidr};
        use lumen_sockabi::Family;

        let seeded_name = |name: &[u8]| -> [u8; ifreq::IFREQ_LEN] {
            let mut raw = [0xAAu8; ifreq::IFREQ_LEN];
            raw[ifreq::IFREQ_NAME_OFFSET..ifreq::IFREQ_NAME_OFFSET + name.len()].copy_from_slice(name);
            raw[ifreq::IFREQ_NAME_OFFSET + name.len()] = 0;
            raw
        };

        let lo = NetIfInfo {
            index: 1,
            name: "lo",
            flags: LO_FLAGS,
            mtu: 65535,
            arphrd: ifreq::ARPHRD_LOOPBACK,
            mac: [0; 6],
            ipv4: Some(Ipv4Cidr::new(Ipv4Address::new(127, 0, 0, 1), 8)),
        };
        let eth_mac = [0x52, 0x54, 0x00, 0x12, 0x34, 0x56];
        let eth_running_flags = ETH_BASE_FLAGS | (iff::IFF_RUNNING as i16);
        let eth_no_v4 = NetIfInfo {
            index: 2,
            name: "eth0",
            flags: eth_running_flags,
            mtu: 1500,
            arphrd: ifreq::ARPHRD_ETHER,
            mac: eth_mac,
            ipv4: None,
        };
        let eth_with_v4 = NetIfInfo { ipv4: Some(Ipv4Cidr::new(Ipv4Address::new(10, 0, 2, 15), 24)), ..eth_no_v4 };

        // 1. lo only: eth0 absent -> ENODEV; ADDR/NETMASK refused on AF_UNIX and AF_INET6;
        //    ":alias" lookup finds lo and keeps original ifr_name.
        let only_lo = [lo];
        let mut raw = seeded_name(b"eth0");
        kassert_eq!(handle_ifreq(ioctl::SIOCGIFINDEX, Family::Inet, &only_lo, &mut raw), Err(errno::ENODEV));
        let mut raw = [0xAAu8; ifreq::IFREQ_LEN];
        put_i32(&mut raw, ifreq::IFREQ_DATA_OFFSET, 2);
        kassert_eq!(handle_ifreq(ioctl::SIOCGIFNAME, Family::Unix, &only_lo, &mut raw), Err(errno::ENODEV));
        for fam in [Family::Unix, Family::Inet6] {
            let mut raw = seeded_name(b"lo");
            kassert_eq!(handle_ifreq(ioctl::SIOCGIFADDR, fam, &only_lo, &mut raw), Err(errno::ENOTTY));
            kassert_eq!(handle_ifreq(ioctl::SIOCGIFNETMASK, fam, &only_lo, &mut raw), Err(errno::ENOTTY));
        }
        let mut raw = seeded_name(b"lo:0");
        kassert_eq!(handle_ifreq(ioctl::SIOCGIFFLAGS, Family::Unix, &only_lo, &mut raw), Ok(()));
        kassert_eq!(&raw[0..5], b"lo:0\0");
        kassert_eq!(i16::from_le_bytes(raw[16..18].try_into().unwrap()), 0x49);

        // `:alias` on SIOCGIFADDR/SIOCGIFNETMASK: known base device -> EADDRNOTAVAIL
        // (Linux devinet_ioctl matches full ifr_name against ifa_label); unknown base -> ENODEV.
        for cmd in [ioctl::SIOCGIFADDR, ioctl::SIOCGIFNETMASK] {
            let mut raw = seeded_name(b"lo:0");
            kassert_eq!(handle_ifreq(cmd, Family::Inet, &only_lo, &mut raw), Err(errno::EADDRNOTAVAIL));
            let mut raw = seeded_name(b"nosuch:0");
            kassert_eq!(handle_ifreq(cmd, Family::Inet, &only_lo, &mut raw), Err(errno::ENODEV));
        }
        let mut raw = seeded_name(b"nosuch:0");
        kassert_eq!(handle_ifreq(ioctl::SIOCGIFFLAGS, Family::Inet, &only_lo, &mut raw), Err(errno::ENODEV));

        // 2. lo + eth0 without IPv4: eth0 metadata succeeds (literal flags 0x1043 link up,
        //    0x1003 link down), ADDR/NETMASK -> EADDRNOTAVAIL, SIOCGIFCONF counts only lo (40 B).
        let with_unconfigured_eth = [lo, eth_no_v4];
        let mut raw = seeded_name(b"eth0");
        kassert_eq!(handle_ifreq(ioctl::SIOCGIFINDEX, Family::Unix, &with_unconfigured_eth, &mut raw), Ok(()));
        kassert_eq!(get_i32(&raw, ifreq::IFREQ_DATA_OFFSET), 2);

        let mut raw = [0xAAu8; ifreq::IFREQ_LEN];
        put_i32(&mut raw, ifreq::IFREQ_DATA_OFFSET, 2);
        kassert_eq!(handle_ifreq(ioctl::SIOCGIFNAME, Family::Unix, &with_unconfigured_eth, &mut raw), Ok(()));
        kassert_eq!(&raw[0..4], b"eth0");
        kassert_eq!(&raw[4..ifreq::IFNAMSIZ], &[0u8; ifreq::IFNAMSIZ - 4]);

        let mut raw = seeded_name(b"eth0");
        kassert_eq!(handle_ifreq(ioctl::SIOCGIFFLAGS, Family::Unix, &with_unconfigured_eth, &mut raw), Ok(()));
        kassert_eq!(i16::from_le_bytes(raw[16..18].try_into().unwrap()), 0x1043);

        let eth_link_down = NetIfInfo { flags: ETH_BASE_FLAGS, ..eth_no_v4 };
        let mut raw = seeded_name(b"eth0");
        kassert_eq!(handle_ifreq(ioctl::SIOCGIFFLAGS, Family::Unix, &[lo, eth_link_down], &mut raw), Ok(()));
        kassert_eq!(i16::from_le_bytes(raw[16..18].try_into().unwrap()), 0x1003);

        let mut raw = seeded_name(b"eth0");
        kassert_eq!(handle_ifreq(ioctl::SIOCGIFMTU, Family::Unix, &with_unconfigured_eth, &mut raw), Ok(()));
        kassert_eq!(get_i32(&raw, ifreq::IFREQ_DATA_OFFSET), 1500);

        let mut raw = seeded_name(b"eth0");
        kassert_eq!(handle_ifreq(ioctl::SIOCGIFHWADDR, Family::Unix, &with_unconfigured_eth, &mut raw), Ok(()));
        let hw = &raw[ifreq::IFREQ_DATA_OFFSET..ifreq::IFREQ_DATA_OFFSET + ifreq::SOCKADDR_LEN];
        kassert_eq!(u16::from_le_bytes(hw[0..2].try_into().unwrap()), ifreq::ARPHRD_ETHER);
        kassert_eq!(&hw[2..8], &eth_mac);
        kassert_eq!(&hw[8..16], &[0u8; 8]);

        let mut raw = seeded_name(b"eth0");
        kassert_eq!(
            handle_ifreq(ioctl::SIOCGIFADDR, Family::Inet, &with_unconfigured_eth, &mut raw),
            Err(errno::EADDRNOTAVAIL)
        );
        kassert_eq!(
            handle_ifreq(ioctl::SIOCGIFNETMASK, Family::Inet, &with_unconfigured_eth, &mut raw),
            Err(errno::EADDRNOTAVAIL)
        );

        let mut out = [[0xAAu8; ifreq::IFREQ_LEN]; 2];
        kassert_eq!(encode_ifconf(&with_unconfigured_eth, 0, true, &mut out), (40, 0));
        kassert_eq!(encode_ifconf(&with_unconfigured_eth, 80, false, &mut out), (40, 1));
        kassert_eq!(&out[0][0..3], b"lo\0");

        // 3. lo + eth0 with 10.0.2.15/24 + /0 and /32 netmasks + SIOCGIFCONF truncation boundaries.
        let both_v4 = [lo, eth_with_v4];
        let mut raw = seeded_name(b"eth0");
        kassert_eq!(handle_ifreq(ioctl::SIOCGIFADDR, Family::Inet, &both_v4, &mut raw), Ok(()));
        let sin = &raw[ifreq::IFREQ_DATA_OFFSET..ifreq::IFREQ_DATA_OFFSET + ifreq::SOCKADDR_LEN];
        kassert_eq!(u16::from_le_bytes(sin[0..2].try_into().unwrap()), net::AF_INET as u16);
        kassert_eq!(&sin[2..4], &[0u8; 2]);
        kassert_eq!(&sin[4..8], &[10, 0, 2, 15]);
        kassert_eq!(&sin[8..16], &[0u8; 8]);

        for (prefix, expected_mask) in [(0u8, [0, 0, 0, 0]), (24, [255, 255, 255, 0]), (32, [255, 255, 255, 255])] {
            let eth_mask = NetIfInfo { ipv4: Some(Ipv4Cidr::new(Ipv4Address::new(10, 0, 2, 15), prefix)), ..eth_no_v4 };
            let mut raw = seeded_name(b"eth0");
            kassert_eq!(handle_ifreq(ioctl::SIOCGIFNETMASK, Family::Inet, &[lo, eth_mask], &mut raw), Ok(()));
            let m = &raw[ifreq::IFREQ_DATA_OFFSET..ifreq::IFREQ_DATA_OFFSET + ifreq::SOCKADDR_LEN];
            kassert_eq!(u16::from_le_bytes(m[0..2].try_into().unwrap()), net::AF_INET as u16);
            kassert_eq!(&m[2..4], &[0u8; 2]);
            kassert_eq!(&m[4..8], &expected_mask);
            kassert_eq!(&m[8..16], &[0u8; 8]);
        }

        // SIOCGIFCONF whole-entry truncation: NULL probe -> 80; -1/0/39 -> 0; 40/79 -> 40; 80 -> 80.
        kassert_eq!(encode_ifconf(&both_v4, 0, true, &mut out), (80, 0));
        kassert_eq!(encode_ifconf(&both_v4, -1, false, &mut out), (0, 0));
        kassert_eq!(encode_ifconf(&both_v4, 0, false, &mut out), (0, 0));
        kassert_eq!(encode_ifconf(&both_v4, 39, false, &mut out), (0, 0));
        kassert_eq!(encode_ifconf(&both_v4, 40, false, &mut out), (40, 1));
        kassert_eq!(&out[0][0..3], b"lo\0");
        kassert_eq!(encode_ifconf(&both_v4, 79, false, &mut out), (40, 1));
        kassert_eq!(encode_ifconf(&both_v4, 80, false, &mut out), (80, 2));
        kassert_eq!(&out[0][0..3], b"lo\0");
        kassert_eq!(&out[0][20..24], &[127, 0, 0, 1]);
        kassert_eq!(&out[1][0..5], b"eth0\0");
        kassert_eq!(&out[1][20..24], &[10, 0, 2, 15]);

        // Unknown cmd on pure encoder -> ENOTTY (never panics).
        let mut raw = seeded_name(b"lo");
        kassert_eq!(handle_ifreq(ioctl::TCGETS, Family::Inet, &both_v4, &mut raw), Err(errno::ENOTTY));

        Ok(())
    }
);

crate::ktest!(
    fn kernel_datagram_send_delivers_inline_without_pipe_lock() {
        use super::icmp::{IcmpKind, IcmpState};
        use super::inet::{InetSocket, Proto};
        use super::sock::{RecvIo, SendIo, SockOps, UserIovec};
        use crate::kassert_eq;
        use crate::linux::process;
        use lumen_sockabi::{Family, SockAddr};
        process::in_test_process(|_| {
            let lo = SockAddr::Inet(core::net::SocketAddrV4::new(core::net::Ipv4Addr::LOCALHOST, 0));
            for proto in [Proto::Udp, Proto::Icmp(IcmpState::new(IcmpKind::Ping))] {
                let ping = matches!(proto, Proto::Icmp(_));
                let receiver = InetSocket::new(Family::Inet, proto).map_err(|_| "receiver")?;
                receiver.bind(&lo).map_err(|_| "bind")?;
                let sender = if ping {
                    Arc::clone(&receiver)
                } else {
                    InetSocket::new(Family::Inet, Proto::Udp).map_err(|_| "sender")?
                };
                let dst = if ping { lo } else { receiver.local_name().map_err(|_| "name")? };
                let packet = [8, 0, 0, 0, 0x12, 0x34, 0, 1];
                let pause = PausedWorker::worker_only();
                let mut io = SendIo {
                    under_pipe_lock: false,
                    iov: UserIovec::from_kernel(&packet),
                    to: Some(dst),
                    named: true,
                    rights: Vec::new(),
                    creds: None,
                    flags: 0,
                    nonblock: true,
                };
                kassert_eq!(sender.send(&mut io), Ok(packet.len()));
                let mut bytes = [0; 64];
                let mut recv = RecvIo { iov: UserIovec::from_kernel_output(&mut bytes), flags: 0, nonblock: true };
                kassert_eq!(receiver.recv(&mut recv).map_err(|_| "inline receive")?.bytes, packet.len());
                drop(pause);
            }
            Ok(())
        })?
    }
);

crate::ktest!(
    fn tun_attach_detach_and_reuse() {
        tun_tests::cycle()
    }
);
crate::ktest!(
    fn tun_exclusive_attach() {
        tun_tests::exclusive()
    }
);
crate::ktest!(
    fn tun_queue_drops() {
        tun_tests::drops()
    }
);
crate::ktest!(
    fn tun_uplink_keeps_peer_policy() {
        tun_tests::policy()
    }
);
crate::ktest!(
    fn tun_peer_generation() {
        tun_tests::generation()
    }
);
