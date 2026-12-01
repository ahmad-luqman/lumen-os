//! Process timers. Expiry, queue inspection, send and rearm share PROCS then siglock.

use super::{PROCS, Process, SignalState, UserThread};
use crate::linux::{errno, general};
use crate::{sched, sync::SpinLock, time};
use alloc::collections::BTreeMap;
use alloc::sync::{Arc, Weak};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use lumen_signal::Signal;
use lumen_signal::pending::{Enqueued, PendingSignal, SenderClass, SigInfo};
use lumen_signal::timer::Setting;

/// Nanoseconds charged per scheduler timer tick (1 ms at 1 kHz).
pub const CPU_TICK_NS: u64 = 1_000_000_000 / crate::time::TICK_HZ;
const _: () = assert!(crate::time::TICK_HZ == 1_000 && CPU_TICK_NS == 1_000_000);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ItimerKind {
    Real,
    Virtual,
    Prof,
}

impl ItimerKind {
    pub fn from_which(which: i32) -> Result<Self, u32> {
        match which {
            0 => Ok(Self::Real),
            1 => Ok(Self::Virtual),
            2 => Ok(Self::Prof),
            _ => Err(errno::EINVAL),
        }
    }
}

/// Number of currently armed CPU-time interval timers (`ITIMER_VIRTUAL` +
/// `ITIMER_PROF`) across all processes. Lets `sched::tick` skip locking
/// `Process::signal` with one atomic load when none are armed.
static CPU_ITIMERS_ARMED: AtomicUsize = AtomicUsize::new(0);
static CPU_EXPIRED: AtomicBool = AtomicBool::new(false);
static CPU_TIMER_PROCS: SpinLock<BTreeMap<u32, Weak<Process>>> = SpinLock::new(BTreeMap::new());

/// Per-process CPU-time interval timer (`ITIMER_VIRTUAL` or `ITIMER_PROF`).
#[derive(Debug, Default)]
struct CpuItimer {
    remaining_ns: u64,
    interval_ns: u64,
}

impl CpuItimer {
    fn is_armed(&self) -> bool {
        self.remaining_ns != 0
    }

    fn get(&self) -> (u64, u64) {
        (self.interval_ns, self.remaining_ns)
    }

    fn set(&mut self, interval_ns: u64, value_ns: u64) -> (u64, u64) {
        let old = self.get();
        let was_armed = self.remaining_ns != 0;
        if value_ns == 0 {
            self.remaining_ns = 0;
            self.interval_ns = 0;
            if was_armed {
                CPU_ITIMERS_ARMED.fetch_sub(1, Ordering::Release);
            }
        } else {
            self.remaining_ns = value_ns;
            self.interval_ns = interval_ns;
            if !was_armed {
                CPU_ITIMERS_ARMED.fetch_add(1, Ordering::Release);
            }
        }
        old
    }

    fn disarm(&mut self) {
        let _ = self.set(0, 0);
    }

    /// Count down by `elapsed_ns`. Returns `true` when the timer expires,
    /// reloading a periodic interval (preserving phase across fractional or
    /// sub-tick intervals) or disarming a one-shot timer.
    fn tick(&mut self, elapsed_ns: u64) -> bool {
        if self.remaining_ns == 0 || elapsed_ns == 0 {
            return false;
        }
        if self.remaining_ns > elapsed_ns {
            self.remaining_ns -= elapsed_ns;
            return false;
        }
        let overshoot = elapsed_ns - self.remaining_ns;
        if self.interval_ns == 0 {
            self.remaining_ns = 0;
            CPU_ITIMERS_ARMED.fetch_sub(1, Ordering::Release);
        } else {
            self.remaining_ns = self.interval_ns - (overshoot % self.interval_ns);
        }
        true
    }
}

impl Drop for CpuItimer {
    fn drop(&mut self) {
        if self.remaining_ns != 0 {
            CPU_ITIMERS_ARMED.fetch_sub(1, Ordering::Release);
        }
    }
}

fn remove_cpu_timer_proc(pid: u32, expected: Option<*const Process>) {
    let mut map = CPU_TIMER_PROCS.lock();
    let matches = match expected {
        Some(ptr) => map.get(&pid).is_some_and(|cur| core::ptr::eq(cur.as_ptr(), ptr)),
        None => true,
    };
    if matches {
        map.remove(&pid);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimerId {
    Real,
    Posix(i32),
}

pub enum TimerNotify {
    Process,
    Thread(Weak<UserThread>),
    None,
}

pub struct PosixTimer {
    pub clock: i32,
    pub notify: TimerNotify,
    signal: Signal,
    sival: u64,
    setting: Setting,
    instance: Option<u64>,
    birth: u64,
}

impl PosixTimer {
    fn new(clock: i32, notify: TimerNotify, signal: Signal, sival: u64) -> Self {
        Self { clock, notify, signal, sival, setting: Setting::default(), instance: None, birth: 0 }
    }
}

pub struct Timers {
    real: PosixTimer,
    virt: CpuItimer,
    prof: CpuItimer,
    pending_virt: bool,
    pending_prof: bool,
    posix: BTreeMap<i32, PosixTimer>,
    next_instance: u64,
    owner: Option<(u32, Weak<Process>)>,
    #[cfg(feature = "ktest")]
    test_now: Option<u64>,
}
impl Default for Timers {
    fn default() -> Self {
        Self {
            real: PosixTimer::new(1, TimerNotify::Process, Signal::ALRM, 0),
            virt: CpuItimer::default(),
            prof: CpuItimer::default(),
            pending_virt: false,
            pending_prof: false,
            posix: BTreeMap::new(),
            next_instance: 0,
            owner: None,
            #[cfg(feature = "ktest")]
            test_now: None,
        }
    }
}

impl Timers {
    pub fn get(&self, id: TimerId) -> Result<&PosixTimer, u32> {
        match id {
            TimerId::Real => Ok(&self.real),
            TimerId::Posix(id) => self.posix.get(&id).ok_or(errno::EINVAL),
        }
    }
    fn get_mut(&mut self, id: TimerId) -> Result<&mut PosixTimer, u32> {
        match id {
            TimerId::Real => Ok(&mut self.real),
            TimerId::Posix(id) => self.posix.get_mut(&id).ok_or(errno::EINVAL),
        }
    }
    fn now(&self) -> u64 {
        #[cfg(feature = "ktest")]
        if let Some(now) = self.test_now {
            return now;
        }
        time::now_ns()
    }
    /// Account a consumed notification before either sigwait or a handler sees it.
    pub fn delivered(&mut self, entry: PendingSignal) -> SigInfo {
        let mut info = entry.info();
        let Some(instance) = entry.timer_instance() else { return info };
        let now = self.now();
        let Some((&id, timer)) = self.posix.iter_mut().find(|(_, t)| t.instance == Some(instance)) else { return info };
        let (pid, owner) = self.owner.as_ref().expect("armed timer owner");
        remove_entry(*pid, timer);
        let count = timer.setting.forward(now);
        timer.setting.missed(count);
        info.set_timer_overrun(timer.setting.delivered());
        insert_entry_for(*pid, owner, TimerId::Posix(id), timer);
        info
    }
    fn has_cpu_work(&self) -> bool {
        self.virt.is_armed() || self.prof.is_armed() || self.pending_virt || self.pending_prof
    }
    /// Retire global entries before exit can release the pid. Exec retains interval timers.
    pub fn clear(&mut self, pid: u32, exiting: bool) {
        for timer in self.posix.values() {
            remove_entry(pid, timer);
        }
        self.posix.clear();
        if exiting {
            remove_entry(pid, &self.real);
            self.real.setting = Setting::default();
            self.real.instance = None;
            self.virt.disarm();
            self.prof.disarm();
            self.pending_virt = false;
            self.pending_prof = false;
            remove_cpu_timer_proc(pid, None);
        }
    }
}

/// Sentinel owner field in [`Key`] for `TimerFd` entries. Process pids start at
/// [`lumen_proc::INIT_PID`] (1) and [`lumen_proc::FIRST_PID`] (2), so `0` can
/// never collide with a process timer key.
const TIMERFD_OWNER: u32 = 0;

type Key = (u64, u32, u64);
enum Entry {
    Process(Weak<Process>, TimerId),
    TimerFd(Weak<crate::linux::evfd::TimerFd>),
}
static TIMERS: SpinLock<BTreeMap<Key, Entry>> = SpinLock::new(BTreeMap::new());
static EARLIEST: AtomicU64 = AtomicU64::new(u64::MAX);
static WAKE: sched::WaitQueue = sched::WaitQueue::new();

fn publish(map: &BTreeMap<Key, Entry>) {
    EARLIEST.store(map.first_key_value().map_or(u64::MAX, |(key, _)| key.0), Ordering::Release);
}
fn remove_entry(pid: u32, timer: &PosixTimer) {
    if let (Some(deadline), Some(instance)) = (timer.setting.deadline(), timer.instance) {
        let mut map = TIMERS.lock();
        map.remove(&(deadline, pid, instance));
        publish(&map);
    }
}
fn insert_entry(process: &Arc<Process>, id: TimerId, timer: &PosixTimer) {
    insert_entry_for(process.pid(), &Arc::downgrade(process), id, timer);
}
fn insert_entry_for(pid: u32, owner: &Weak<Process>, id: TimerId, timer: &PosixTimer) {
    if !matches!(timer.notify, TimerNotify::None)
        && let (Some(deadline), Some(instance)) = (timer.setting.deadline(), timer.instance)
    {
        let mut map = TIMERS.lock();
        map.insert((deadline, pid, instance), Entry::Process(owner.clone(), id));
        publish(&map);
    }
}

/// Apply a timerfd `Requeue` (remove old key, insert new key) to `TIMERS`,
/// keyed `(deadline, TIMERFD_OWNER, instance)`.
///
/// Call only through `TimerFd::apply`, with `count` held.
///
/// Lock order (ARCHITECTURE section 9, level 10c): caller holds the timerfd's
/// `count` lock while calling this; `TIMERS` nests inside it, and `WAKE` is
/// never taken here. Returns `true` when the newly inserted deadline is
/// already due (`<= time::now_ns()`); the caller must invoke [`wake_worker`]
/// only after releasing `TimerFd::count`.
pub(crate) fn requeue_timerfd(
    target: &Weak<crate::linux::evfd::TimerFd>,
    instance: u64,
    requeue: lumen_eventfd::Requeue,
) -> bool {
    if requeue.is_none() {
        return false;
    }
    let (removed, wake) = {
        let mut map = TIMERS.lock();
        let removed = requeue.remove.and_then(|old| map.remove(&(old, TIMERFD_OWNER, instance)));
        debug_assert!(matches!(removed, None | Some(Entry::TimerFd(_))), "requeue_timerfd removed non-timerfd entry");
        if let Some(new) = requeue.insert {
            map.insert((new, TIMERFD_OWNER, instance), Entry::TimerFd(target.clone()));
        }
        publish(&map);
        (removed, requeue.insert.is_some_and(|new| new <= time::now_ns()))
    };
    drop(removed);
    wake
}

/// Wake the background `timers` worker thread (call outside `TimerFd::count`
/// and `TIMERS`).
pub(crate) fn wake_worker() {
    WAKE.wake_all();
}

/// Whether `TIMERS` currently holds any entry for timerfd `instance` (ktests).
#[cfg(feature = "ktest")]
pub(crate) fn has_timerfd_entry(instance: u64) -> bool {
    TIMERS.lock().keys().any(|key| key.1 == TIMERFD_OWNER && key.2 == instance)
}

/// Boot CPU tick: one deadline load while idle; signal generation stays in thread context.
pub fn on_tick() {
    let deadline = EARLIEST.load(Ordering::Acquire);
    if deadline != u64::MAX && time::now_ns() >= deadline {
        WAKE.wake_all();
    }
}

#[cfg(feature = "ktest")]
static WORKER_GATE: crate::sync::SleepMutex<()> = crate::sync::SleepMutex::new(());

pub fn init() {
    let _ = sched::spawn("timers", || {
        loop {
            WAKE.wait_until(|| {
                if CPU_EXPIRED.load(Ordering::SeqCst) {
                    return true;
                }
                let deadline = EARLIEST.load(Ordering::Acquire);
                deadline != u64::MAX && time::now_ns() >= deadline
            });
            #[cfg(feature = "ktest")]
            let _worker = WORKER_GATE.lock();
            drain_cpu_timers();
            let now = time::now_ns();
            let expired: Vec<_> = {
                let mut map = TIMERS.lock();
                let mut expired = Vec::new();
                while map.first_key_value().is_some_and(|(key, _)| key.0 <= now) {
                    expired.push(map.pop_first().unwrap());
                }
                publish(&map);
                expired
            };
            for ((_, _, instance), entry) in expired {
                match entry {
                    Entry::Process(owner, id) => {
                        if let Some(process) = owner.upgrade() {
                            PROCS.lock().expire_timer(&process, id, instance, now);
                            // The final Process reference is dropped outside all locks.
                        }
                    }
                    Entry::TimerFd(timerfd) => {
                        if let Some(timerfd) = timerfd.upgrade() {
                            timerfd.expire(now);
                            // The final TimerFd reference is dropped outside all locks.
                        }
                    }
                }
            }
        }
    })
    .expect("timers thread");
}

/// A creation receipt prevents failed copyout from deleting a reused numeric id.
pub struct Created {
    pub id: i32,
    birth: u64,
}

pub fn cancel_create(process: &Process, created: Created) {
    let mut state = process.signal.lock();
    if state.timers.posix.get(&created.id).is_some_and(|t| t.birth == created.birth) {
        let timer = state.timers.posix.remove(&created.id).unwrap();
        remove_entry(process.pid(), &timer);
        if let Some(instance) = timer.instance {
            state.pending.discard_timer(instance);
        }
    }
}

/// Validate a SIGEV_THREAD_ID under the same table hold as creation.
pub fn create(
    process: &Arc<Process>,
    clock: i32,
    mode: i32,
    signal: u32,
    value: Option<u64>,
    tid: u32,
) -> Result<Created, u32> {
    if !matches!(clock, 0 | 1 | 7) {
        return Err(errno::EINVAL);
    }
    let table = PROCS.lock();
    let notify = match mode {
        0 | 2 => TimerNotify::Process,
        1 => TimerNotify::None,
        4 => {
            let target = table.lookup_thread(tid).ok_or(errno::EINVAL)?;
            if !Arc::ptr_eq(target.process(), process) {
                return Err(errno::EINVAL);
            }
            TimerNotify::Thread(Arc::downgrade(&target))
        }
        _ => return Err(errno::EINVAL),
    };
    // Linux ignores the unused signo for SIGEV_NONE.
    let signal = if mode == 1 { Signal::ALRM } else { Signal::new(signal).ok_or(errno::EINVAL)? };
    let mut state = process.signal.lock();
    let id = (0..32).find(|id| !state.timers.posix.contains_key(id)).ok_or(errno::EAGAIN)?;
    let birth = state.timers.next_instance.checked_add(1).ok_or(errno::EAGAIN)?;
    state.timers.next_instance = birth;
    let mut timer = PosixTimer::new(clock, notify, signal, value.unwrap_or(id as u64));
    timer.birth = birth;
    state.timers.owner = Some((process.pid(), Arc::downgrade(process)));
    state.timers.posix.insert(id, timer);
    Ok(Created { id, birth })
}

/// Snapshot `ITIMER_REAL`, `ITIMER_VIRTUAL`, or `ITIMER_PROF`.
pub fn get_itimer(process: &Process, which: i32) -> Result<(u64, u64), u32> {
    match ItimerKind::from_which(which)? {
        ItimerKind::Real => get(process, TimerId::Real),
        ItimerKind::Virtual => Ok(process.signal.lock().timers.virt.get()),
        ItimerKind::Prof => Ok(process.signal.lock().timers.prof.get()),
    }
}

/// Replace `ITIMER_REAL`, `ITIMER_VIRTUAL`, or `ITIMER_PROF`, returning the
/// previous `(interval_ns, remaining_ns)`. Disarming clears the interval and
/// preserves any already-pending signal.
pub fn set_itimer(process: &Arc<Process>, which: i32, interval: u64, value: u64) -> Result<(u64, u64), u32> {
    match ItimerKind::from_which(which)? {
        ItimerKind::Real => set(process, TimerId::Real, interval, value, false),
        kind @ (ItimerKind::Virtual | ItimerKind::Prof) => {
            let mut state = process.signal.lock();
            let old = match kind {
                ItimerKind::Virtual => state.timers.virt.set(interval, value),
                ItimerKind::Prof => state.timers.prof.set(interval, value),
                ItimerKind::Real => unreachable!(),
            };
            if state.timers.has_cpu_work() {
                CPU_TIMER_PROCS.lock().insert(process.pid(), Arc::downgrade(process));
            } else {
                remove_cpu_timer_proc(process.pid(), Some(Arc::as_ptr(process)));
            }
            Ok(old)
        }
    }
}

/// Charge one scheduler timer tick (1 ms) against the running thread's process
/// CPU-time interval timers (`ITIMER_VIRTUAL` on user ticks only, `ITIMER_PROF`
/// on both user and system ticks).
///
/// Called from `sched::tick` with interrupts off and no lock held
/// (`irq::depth() == 0`). Does no allocation; expired notifications wake the
/// `timers` worker thread to deliver `SIGVTALRM`/`SIGPROF` in thread context.
pub fn on_cpu_tick(thread: &UserThread, from_user: bool) {
    if CPU_ITIMERS_ARMED.load(Ordering::Acquire) == 0 {
        return;
    }
    if tick_cpu_process(thread.process(), from_user, CPU_TICK_NS) {
        CPU_EXPIRED.store(true, Ordering::SeqCst);
        WAKE.wake_all();
    }
}

fn tick_cpu_process(process: &Process, from_user: bool, elapsed_ns: u64) -> bool {
    let mut state = process.signal.lock();
    if !state.timers.prof.is_armed() && (!from_user || !state.timers.virt.is_armed()) {
        return false;
    }
    let virt_expired = from_user && state.timers.virt.tick(elapsed_ns);
    let prof_expired = state.timers.prof.tick(elapsed_ns);
    if virt_expired {
        state.timers.pending_virt = true;
    }
    if prof_expired {
        state.timers.pending_prof = true;
    }
    virt_expired || prof_expired
}

fn deliver_cpu_timers(process: &Process) {
    let mut state = process.signal.lock();
    let send_virt = core::mem::replace(&mut state.timers.pending_virt, false);
    let send_prof = core::mem::replace(&mut state.timers.pending_prof, false);
    if send_virt {
        let _ = state.send(None, SigInfo::new(Signal::VTALRM, general::SI_KERNEL as i32), SenderClass::Other);
    }
    if send_prof {
        let _ = state.send(None, SigInfo::new(Signal::PROF, general::SI_KERNEL as i32), SenderClass::Other);
    }
    if !state.timers.has_cpu_work() {
        remove_cpu_timer_proc(process.pid(), Some(process as *const Process));
    }
}

fn drain_cpu_timers() {
    if !CPU_EXPIRED.swap(false, Ordering::SeqCst) {
        return;
    }
    let procs: Vec<(u32, Weak<Process>)> = {
        let map = CPU_TIMER_PROCS.lock();
        map.iter().map(|(&pid, w)| (pid, w.clone())).collect()
    };
    for (pid, weak) in procs {
        if let Some(process) = weak.upgrade() {
            deliver_cpu_timers(&process);
        } else {
            remove_cpu_timer_proc(pid, Some(weak.as_ptr()));
        }
    }
}

/// Snapshot time left and interval, preserving pending-notification accounting.
pub fn get(process: &Process, id: TimerId) -> Result<(u64, u64), u32> {
    let mut state = process.signal.lock();
    let now = state.timers.now();
    let pending = notification_pending(&state, id)?;
    Ok(snapshot(state.timers.get_mut(id)?, pending, now))
}
fn notification_pending(state: &SignalState, id: TimerId) -> Result<bool, u32> {
    Ok(matches!(id, TimerId::Posix(_))
        && state.timers.get(id)?.instance.is_some_and(|instance| state.pending.any_timer(instance)))
}
fn snapshot(timer: &mut PosixTimer, pending: bool, now: u64) -> (u64, u64) {
    if matches!(timer.notify, TimerNotify::None) {
        let count = timer.setting.forward(now);
        timer.setting.missed(count);
    }
    // common_timer_get forwards a periodic timer while its notification is
    // pending. Project the remainder without moving the live deadline: the
    // worker or delivery still accounts every period exactly once.
    let mut reported = timer.setting;
    if pending && reported.interval() != 0 {
        reported.forward(now);
    }
    (reported.interval(), reported.remaining(now))
}

/// Replace a setting and invalidate captured expiries. Only POSIX timers cancel
/// their queued notifications; a pending ITIMER_REAL SIGALRM survives disarming.
pub fn set(process: &Arc<Process>, id: TimerId, interval: u64, value: u64, absolute: bool) -> Result<(u64, u64), u32> {
    let mut state = process.signal.lock();
    let clock = state.timers.get(id)?.clock;
    let now = state.timers.now();
    let pending = notification_pending(&state, id)?;
    let setting = if absolute && clock == 0 {
        let (sec, ns) = time::realtime_sec_nsec();
        let real = sec.saturating_mul(1_000_000_000).saturating_add(ns);
        Setting::realtime(value, interval, real, time::now_ns())
    } else {
        let deadline = (value != 0).then(|| if absolute { value } else { now.saturating_add(value) });
        Setting::new(deadline, interval)
    };
    let instance = if setting.deadline().is_some() {
        let next = state.timers.next_instance.checked_add(1).ok_or(errno::EAGAIN)?;
        state.timers.next_instance = next;
        Some(next)
    } else {
        None
    };
    if matches!(id, TimerId::Posix(_))
        && let Some(previous) = state.timers.get(id)?.instance
    {
        state.pending.discard_timer(previous);
    }
    state.timers.owner = Some((process.pid(), Arc::downgrade(process)));
    let timer = state.timers.get_mut(id)?;
    remove_entry(process.pid(), timer);
    let old = snapshot(timer, pending, now);
    timer.setting = setting;
    timer.instance = instance;
    insert_entry(process, id, timer);
    Ok(old)
}

pub fn delete(process: &Process, id: i32) -> Result<(), u32> {
    let mut state = process.signal.lock();
    let timer = state.timers.posix.remove(&id).ok_or(errno::EINVAL)?;
    remove_entry(process.pid(), &timer);
    if let Some(instance) = timer.instance {
        state.pending.discard_timer(instance);
    }
    Ok(())
}
pub fn overrun(process: &Process, id: i32) -> Result<i32, u32> {
    Ok(process.signal.lock().timers.get(TimerId::Posix(id))?.setting.overrun_last())
}

/// None means stale; a live entry may still need rearming without a send.
pub(super) fn prepare(state: &mut SignalState, id: TimerId, instance: u64, now: u64) -> Option<Option<SigInfo>> {
    let timer = state.timers.get_mut(id).ok()?;
    if timer.instance != Some(instance) || !timer.setting.deadline().is_some_and(|deadline| deadline <= now) {
        return None;
    }
    let info = match id {
        TimerId::Real => SigInfo::new(Signal::ALRM, general::SI_KERNEL as i32),
        TimerId::Posix(id) => SigInfo::timer(timer.signal, id, timer.sival),
    };
    if let TimerId::Posix(id) = id
        && state.pending.any_timer(instance)
    {
        state.timers.get_mut(TimerId::Posix(id)).unwrap().setting.missed(1);
        return Some(None);
    }
    Some(Some(info))
}

pub(super) fn finish(
    process: &Arc<Process>,
    state: &mut SignalState,
    id: TimerId,
    now: u64,
    result: Result<Option<Enqueued>, u32>,
) {
    let timer = state.timers.get_mut(id).expect("expiry holds siglock");
    remove_entry(process.pid(), timer);
    let count = timer.setting.forward(now);
    if matches!(id, TimerId::Posix(_)) {
        let refused = matches!(result, Ok(Some(Enqueued::Coalesced)) | Err(_));
        timer.setting.missed(count.saturating_sub(1));
        if refused {
            timer.setting.enqueue_refused();
        }
    }
    insert_entry(process, id, timer);
}

crate::ktest!(
    fn timer_instances_queues_and_overruns() {
        use super::{current_process, current_thread, in_test_process};
        use crate::{kassert, kassert_eq};
        use lumen_signal::{Blocked, SigSet};
        in_test_process(|_| {
            let process = current_process();
            let me = current_thread();
            let wanted = SigSet::of(&[Signal::RTMIN]);
            me.set_blocked(Blocked::new(wanted));
            let id = create(&process, 1, 0, 32, Some(123), 0).map_err(|_| "create")?.id;
            let timer_id = TimerId::Posix(id);
            // Far-future supplied times keep the background worker out of this
            // deterministic test; expiry uses precisely the production path.
            let base = time::now_ns() + 1_000_000_000_000;
            set(&process, timer_id, 10, base, true).map_err(|_| "arm")?;
            let instance = process.signal.lock().timers.get(timer_id).unwrap().instance.unwrap();
            PROCS.lock().expire_timer(&process, timer_id, instance, base + 35);
            kassert_eq!(overrun(&process, id), Ok(0));
            let info = me.wait_signal(wanted, Some(time::now_ns())).map_err(|_| "queued expiry")?;
            kassert_eq!(info.timer_id(), Some(id));
            kassert_eq!(i32::from_le_bytes(info.bytes()[20..24].try_into().unwrap()), 3);
            kassert_eq!(overrun(&process, id), Ok(3));
            PROCS.lock().expire_timer(&process, timer_id, instance, base + 40);
            PROCS.lock().expire_timer(&process, timer_id, instance, base + 50);
            kassert_eq!(overrun(&process, id), Ok(3));
            let info = me.wait_signal(wanted, Some(time::now_ns())).map_err(|_| "periodic expiry")?;
            kassert_eq!(i32::from_le_bytes(info.bytes()[20..24].try_into().unwrap()), 1);
            // A replacement removes a pending notification and captured work.
            PROCS.lock().expire_timer(&process, timer_id, instance, base + 60);
            set(&process, timer_id, 0, base + 100, true).map_err(|_| "replace")?;
            PROCS.lock().expire_timer(&process, timer_id, instance, base + 1000);
            kassert!(!process.signal.lock().pending.any(|i| i.timer_id() == Some(id)));
            kassert_eq!(overrun(&process, id), Ok(0));
            delete(&process, id).map_err(|_| "delete")?;
            let reused = create(&process, 1, 0, 32, None, 0).map_err(|_| "reuse")?.id;
            kassert_eq!(reused, id);
            set(&process, timer_id, 0, base + 200, true).map_err(|_| "new arm")?;
            PROCS.lock().expire_timer(&process, timer_id, instance, base + 1000);
            kassert!(!process.signal.lock().pending.any(|_| true));
            delete(&process, id).map_err(|_| "cleanup")?;
            kassert!(!TIMERS.lock().keys().any(|key| key.1 == process.pid()));
            Ok(())
        })?
    }
);

crate::ktest!(
    fn timer_dead_identity_exec_and_exit_cleanup() {
        use super::{add_ktest_thread, current_process, current_thread, in_test_process, remove_ktest_thread};
        use crate::{kassert, kassert_eq};
        use lumen_signal::{Blocked, SigSet};
        in_test_process(|_| {
            let process = current_process();
            current_thread().set_blocked(Blocked::new(SigSet::of(&[Signal::RTMIN, Signal::ALRM])));
            let target = add_ktest_thread(&process)?;
            let id = create(&process, 1, 4, 32, None, target.tid()).map_err(|_| "thread timer")?.id;
            let base = time::now_ns() + 1_000_000_000_000;
            set(&process, TimerId::Posix(id), 10, base, true).map_err(|_| "arm")?;
            let instance = process.signal.lock().timers.get(TimerId::Posix(id)).unwrap().instance.unwrap();
            remove_ktest_thread(&target);
            let replacement = add_ktest_thread(&process)?;
            PROCS.lock().expire_timer(&process, TimerId::Posix(id), instance, base);
            let pending = process.signal.lock().pending.any(|_| true);
            let deadline = process.signal.lock().timers.get(TimerId::Posix(id)).unwrap().setting.deadline();
            remove_ktest_thread(&replacement);
            kassert!(!pending);
            kassert_eq!(deadline, Some(base + 10));
            set(&process, TimerId::Real, 0, base, true).map_err(|_| "real")?;
            process.exec_signals(current_thread().tid());
            kassert_eq!(overrun(&process, id), Err(errno::EINVAL));
            kassert!(process.signal.lock().timers.real.instance.is_some());
            PROCS.lock().expire_timer(&process, TimerId::Posix(id), instance, base + 100);
            kassert!(!process.signal.lock().pending.any(|_| true));
            // Exit's production retirement removes every key before pid reuse.
            process.signal.lock().timers.clear(process.pid(), true);
            kassert!(!TIMERS.lock().keys().any(|key| key.1 == process.pid()));
            Ok(())
        })?
    }
);

crate::ktest!(
    fn timer_send_effects_and_creation_rollback() {
        use super::{current_process, current_thread, in_test_process, send_process_checked, set_current_action};
        use crate::{kassert, kassert_eq};
        use lumen_signal::pending::SenderClass;
        use lumen_signal::{Blocked, SigSet};
        in_test_process(|pid| {
            let process = current_process();
            let me = current_thread();
            me.set_blocked(Blocked::new(SigSet::of(&[Signal::ALRM, Signal::RTMIN])));
            let receipt = create(&process, 1, 0, 14, None, 0).map_err(|_| "create")?;
            let id = receipt.id;
            delete(&process, id).map_err(|_| "delete")?;
            let new = create(&process, 1, 0, 14, None, 0).map_err(|_| "reuse")?;
            kassert_eq!(new.id, id);
            cancel_create(&process, receipt);
            kassert_eq!(overrun(&process, id), Ok(0));
            let base = time::now_ns() + 1_000_000_000_000;
            set(&process, TimerId::Posix(id), 10, base, true).map_err(|_| "arm")?;
            let instance = process.signal.lock().timers.get(TimerId::Posix(id)).unwrap().instance.unwrap();
            send_process_checked(pid as i32, Ok(Some(SigInfo::new(Signal::ALRM, 0))), SenderClass::SiUser)
                .map_err(|_| "other sender")?;
            PROCS.lock().expire_timer(&process, TimerId::Posix(id), instance, base);
            let wanted = SigSet::of(&[Signal::ALRM]);
            let ordinary = me.wait_signal(wanted, Some(time::now_ns())).map_err(|_| "ordinary signal")?;
            kassert_eq!(ordinary.timer_id(), None);
            PROCS.lock().expire_timer(&process, TimerId::Posix(id), instance, base + 10);
            let timer_info = me.wait_signal(wanted, Some(time::now_ns())).map_err(|_| "timer signal")?;
            kassert_eq!(timer_info.timer_id(), Some(id));
            kassert_eq!(overrun(&process, id), Ok(1));
            delete(&process, id).map_err(|_| "delete")?;
            // A full RT queue is a refused enqueue, not a queued timer. Its
            // overrun is reported with the next successfully delivered expiry.
            let id = create(&process, 1, 0, 32, None, 0).map_err(|_| "RT timer")?.id;
            set(&process, TimerId::Posix(id), 10, base, true).map_err(|_| "arm RT")?;
            let instance = process.signal.lock().timers.get(TimerId::Posix(id)).unwrap().instance.unwrap();
            let fill =
                || send_process_checked(pid as i32, Ok(Some(SigInfo::new(Signal::RTMIN, 0))), SenderClass::Other);
            for _ in 0..1024 {
                fill().map_err(|_| "fill RT queue")?;
            }
            kassert_eq!(fill(), Err(errno::EAGAIN));
            PROCS.lock().expire_timer(&process, TimerId::Posix(id), instance, base);
            kassert!(!process.signal.lock().pending.any(|i| i.timer_id() == Some(id)));
            process.signal.lock().pending.discard_if(|i| i.signal() == Signal::RTMIN);
            PROCS.lock().expire_timer(&process, TimerId::Posix(id), instance, base + 10);
            let _ = me.wait_signal(SigSet::of(&[Signal::RTMIN]), Some(time::now_ns())).map_err(|_| "after full")?;
            kassert_eq!(overrun(&process, id), Ok(1));
            delete(&process, id).map_err(|_| "cleanup RT")?;
            // SIG_IGN does not suppress CONT's process-tree side effect, but
            // a stale captured expiry must not perform even that side effect.
            set_current_action(Signal::CONT, super::KernelSigaction { handler: 1, ..Default::default() });
            let send_stop =
                || send_process_checked(pid as i32, Ok(Some(SigInfo::new(Signal::STOP, 0))), SenderClass::SiUser);
            send_stop().map_err(|_| "stop")?;
            kassert!(matches!(process.next_signal(pid), super::Delivery::Stop(Signal::STOP)));
            let id = create(&process, 1, 0, 18, None, 0).map_err(|_| "CONT timer")?.id;
            set(&process, TimerId::Posix(id), 10, base, true).map_err(|_| "arm CONT")?;
            let instance = process.signal.lock().timers.get(TimerId::Posix(id)).unwrap().instance.unwrap();
            delete(&process, id).map_err(|_| "delete CONT")?;
            PROCS.lock().expire_timer(&process, TimerId::Posix(id), instance, base);
            let stale_kept_stop = process.stopped.load(Ordering::SeqCst);
            let id = create(&process, 1, 0, 18, None, 0).map_err(|_| "live CONT")?.id;
            set(&process, TimerId::Posix(id), 10, base, true).map_err(|_| "arm live CONT")?;
            let instance = process.signal.lock().timers.get(TimerId::Posix(id)).unwrap().instance.unwrap();
            PROCS.lock().expire_timer(&process, TimerId::Posix(id), instance, base);
            let continued = !process.stopped.load(Ordering::SeqCst);
            let rearmed = process.signal.lock().timers.get(TimerId::Posix(id)).unwrap().setting.deadline();
            delete(&process, id).map_err(|_| "cleanup CONT")?;
            kassert!(stale_kept_stop);
            kassert!(continued);
            kassert_eq!(rearmed, Some(base + 10));
            Ok(())
        })?
    }
);

crate::ktest!(
    fn timer_delivery_forwards_before_worker_and_accounts_handlers() {
        use super::{current_process, current_thread, in_test_process, set_current_action};
        use crate::{kassert, kassert_eq};
        use lumen_signal::{Blocked, SigSet};
        in_test_process(|pid| {
            let _held_worker = WORKER_GATE.lock();
            let process = current_process();
            let me = current_thread();
            set_current_action(
                Signal::RTMIN,
                super::KernelSigaction { handler: 0x400000, flags: general::SA_SIGINFO as u64, ..Default::default() },
            );
            let base = time::now_ns() + 1_000_000_000_000;
            for worker_first in [false, true] {
                me.set_blocked(Blocked::new(SigSet::of(&[Signal::RTMIN])));
                let id = create(&process, 1, 0, 32, None, 0).map_err(|_| "create")?.id;
                set(&process, TimerId::Posix(id), 10, base, true).map_err(|_| "arm")?;
                let instance = process.signal.lock().timers.get(TimerId::Posix(id)).unwrap().instance.unwrap();
                PROCS.lock().expire_timer(&process, TimerId::Posix(id), instance, base);
                // The worker owns an expired entry but has not taken siglock.
                let captured = TIMERS.lock().remove(&(base + 10, pid, instance)).ok_or("capture")?;
                if worker_first {
                    PROCS.lock().expire_timer(&process, TimerId::Posix(id), instance, base + 35);
                }
                process.signal.lock().timers.test_now = Some(base + 35);
                me.set_blocked(Blocked::EMPTY);
                let super::Delivery::Handler(delivery) = process.next_signal(me.tid()) else {
                    return Err("timer handler missing");
                };
                kassert_eq!(i32::from_le_bytes(delivery.info.bytes()[20..24].try_into().unwrap()), 3);
                kassert_eq!(overrun(&process, id), Ok(3));
                // Resuming old captured work cannot generate another signal or
                // count the three periods a second time.
                if !worker_first {
                    PROCS.lock().expire_timer(&process, TimerId::Posix(id), instance, base + 35);
                }
                kassert!(!process.signal.lock().pending.any_timer(instance));
                kassert!(TIMERS.lock().contains_key(&(base + 40, pid, instance)));
                PROCS.lock().expire_timer(&process, TimerId::Posix(id), instance, base + 40);
                process.signal.lock().timers.test_now = Some(base + 40);
                me.set_blocked(Blocked::new(SigSet::of(&[Signal::RTMIN])));
                let info =
                    me.wait_signal(SigSet::of(&[Signal::RTMIN]), Some(time::now_ns())).map_err(|_| "next expiry")?;
                kassert_eq!(i32::from_le_bytes(info.bytes()[20..24].try_into().unwrap()), 0);
                kassert_eq!(overrun(&process, id), Ok(0));
                delete(&process, id).map_err(|_| "delete")?;
                drop(captured);
            }
            Ok(())
        })?
    }
);

crate::ktest!(
    fn user_si_timer_cannot_suppress_or_account_kernel_timer() {
        use super::{KTEST_USER_VA, current_process, current_thread, in_test_process};
        use crate::{kassert, kassert_eq};
        use lumen_signal::{Blocked, SigSet};
        in_test_process(|pid| {
            let _held_worker = WORKER_GATE.lock();
            let process = current_process();
            let me = current_thread();
            let wanted = SigSet::of(&[Signal::RTMIN]);
            me.set_blocked(Blocked::new(wanted));
            let id = create(&process, 1, 0, 32, Some(456), 0).map_err(|_| "create")?.id;
            let base = time::now_ns() + 1_000_000_000_000;
            set(&process, TimerId::Posix(id), 10, base, true).map_err(|_| "arm")?;
            let instance = process.signal.lock().timers.get(TimerId::Posix(id)).unwrap().instance.unwrap();
            let mut fake = SigInfo::timer(Signal::RTMIN, id, 123);
            fake.set_timer_overrun(77);
            crate::user::copy_to_user(KTEST_USER_VA, fake.bytes()).map_err(|_| "fake image")?;
            let send_fake = || {
                let mut frame = crate::arch::syscall::SyscallFrame {
                    rax: general::__NR_rt_sigqueueinfo as u64,
                    rdi: pid as u64,
                    rsi: 32,
                    rdx: KTEST_USER_VA,
                    ..Default::default()
                };
                crate::linux::syscall::dispatch(&mut frame);
                frame.rax
            };
            kassert_eq!(send_fake(), 0);
            kassert!(!process.signal.lock().pending.any_timer(instance));
            PROCS.lock().expire_timer(&process, TimerId::Posix(id), instance, base);
            kassert!(process.signal.lock().pending.any_timer(instance));
            PROCS.lock().expire_timer(&process, TimerId::Posix(id), instance, base + 20);
            process.signal.lock().timers.test_now = Some(base + 35);
            let got = me.wait_signal(wanted, Some(time::now_ns())).map_err(|_| "fake dequeue")?;
            kassert_eq!(got, fake);
            kassert_eq!(overrun(&process, id), Ok(0));
            kassert_eq!(process.signal.lock().timers.get(TimerId::Posix(id)).unwrap().setting.overrun(), 2);
            let got = me.wait_signal(wanted, Some(time::now_ns())).map_err(|_| "real dequeue")?;
            kassert_eq!(u64::from_le_bytes(got.bytes()[24..32].try_into().unwrap()), 456);
            kassert_eq!(i32::from_le_bytes(got.bytes()[20..24].try_into().unwrap()), 3);
            kassert_eq!(overrun(&process, id), Ok(3));
            kassert_eq!(send_fake(), 0);
            PROCS.lock().expire_timer(&process, TimerId::Posix(id), instance, base + 40);
            delete(&process, id).map_err(|_| "delete")?;
            kassert_eq!(me.wait_signal(wanted, Some(time::now_ns())).map_err(|_| "retained fake")?, fake);
            kassert!(!process.signal.lock().pending.any(|_| true));
            Ok(())
        })?
    }
);

crate::ktest!(
    fn pending_timer_remainder_preserves_delivery_accounting() {
        use super::{current_process, current_thread, in_test_process};
        use crate::{kassert, kassert_eq};
        use lumen_signal::{Blocked, SigSet};
        in_test_process(|pid| {
            let _held_worker = WORKER_GATE.lock();
            let process = current_process();
            let me = current_thread();
            let wanted = SigSet::of(&[Signal::RTMIN]);
            me.set_blocked(Blocked::new(wanted));
            const MS: u64 = 1_000_000;
            let base = time::now_ns() + 1_000_000_000_000;
            for replace in [false, true] {
                let id = create(&process, 1, 0, 32, None, 0).map_err(|_| "create")?.id;
                let key = TimerId::Posix(id);
                set(&process, key, 10 * MS, base, true).map_err(|_| "arm")?;
                let instance = process.signal.lock().timers.get(key).unwrap().instance.unwrap();
                process.signal.lock().timers.test_now = Some(base + 35 * MS);
                // An overdue but not-yet-queued expiry still reports a positive
                // minimum; reading cannot consume the notification's first period.
                kassert_eq!(get(&process, key), Ok((10 * MS, 1)));
                PROCS.lock().expire_timer(&process, key, instance, base);
                if replace {
                    // Exercise old-value calculation without a preceding get.
                    kassert_eq!(set(&process, key, 0, 0, false), Ok((10 * MS, 5 * MS)));
                    kassert!(!process.signal.lock().pending.any_timer(instance));
                } else {
                    for _ in 0..2 {
                        kassert_eq!(get(&process, key), Ok((10 * MS, 5 * MS)));
                        kassert_eq!(overrun(&process, id), Ok(0));
                    }
                    kassert!(TIMERS.lock().contains_key(&(base + 10 * MS, pid, instance)));
                    let info = me.wait_signal(wanted, Some(time::now_ns())).map_err(|_| "consume")?;
                    kassert_eq!(i32::from_le_bytes(info.bytes()[20..24].try_into().unwrap()), 3);
                    kassert_eq!(overrun(&process, id), Ok(3));
                    PROCS.lock().expire_timer(&process, key, instance, base + 35 * MS);
                    kassert!(!process.signal.lock().pending.any_timer(instance));
                    kassert_eq!(get(&process, key), Ok((10 * MS, 5 * MS)));
                }
                delete(&process, id).map_err(|_| "delete")?;
            }
            Ok(())
        })?
    }
);

crate::ktest!(
    fn refused_oneshot_expiry_reports_loss() {
        use super::{current_process, current_thread, in_test_process, send_process_checked};
        use crate::{kassert, kassert_eq};
        use lumen_signal::pending::SenderClass;
        use lumen_signal::{Blocked, SigSet};
        in_test_process(|pid| {
            let _held_worker = WORKER_GATE.lock();
            let process = current_process();
            let wanted = SigSet::of(&[Signal::RTMIN]);
            current_thread().set_blocked(Blocked::new(wanted));
            let id = create(&process, 1, 0, 32, None, 0).map_err(|_| "create")?.id;
            let key = TimerId::Posix(id);
            let base = time::now_ns() + 1_000_000_000_000;
            set(&process, key, 0, base, true).map_err(|_| "arm")?;
            let instance = process.signal.lock().timers.get(key).unwrap().instance.unwrap();
            let fill =
                || send_process_checked(pid as i32, Ok(Some(SigInfo::new(Signal::RTMIN, 0))), SenderClass::Other);
            for _ in 0..1024 {
                fill().map_err(|_| "fill")?;
            }
            kassert_eq!(fill(), Err(errno::EAGAIN));
            PROCS.lock().expire_timer(&process, key, instance, base);
            kassert!(!process.signal.lock().pending.any_timer(instance));
            kassert_eq!(get(&process, key), Ok((0, 0)));
            kassert_eq!(overrun(&process, id), Ok(1));
            kassert_eq!(overrun(&process, id), Ok(1));
            process.signal.lock().pending.discard_if(|_| true);
            PROCS.lock().expire_timer(&process, key, instance, base + 100);
            kassert!(!process.signal.lock().pending.any(|_| true));
            kassert!(!TIMERS.lock().keys().any(|key| key.1 == pid));
            set(&process, key, 0, base + 100, true).map_err(|_| "rearm")?;
            kassert_eq!(overrun(&process, id), Ok(0));
            delete(&process, id).map_err(|_| "delete")?;
            Ok(())
        })?
    }
);

crate::ktest!(
    fn sleeping_timer_waiter_accounts_overruns_on_resume() {
        use super::{current_process, current_thread, in_test_process};
        use crate::{kassert, kassert_eq};
        use core::sync::atomic::AtomicBool;
        use lumen_signal::{Blocked, SigSet};
        in_test_process(|_| {
            let _held_worker = WORKER_GATE.lock();
            let process = current_process();
            let me = current_thread();
            let wanted = SigSet::of(&[Signal::RTMIN]);
            me.set_blocked(Blocked::new(wanted));
            const MS: u64 = 1_000_000;
            let base = time::now_ns() + 1_000_000_000_000;
            let id = create(&process, 1, 0, 32, None, 0).map_err(|_| "create")?.id;
            set(&process, TimerId::Posix(id), 10 * MS, base, true).map_err(|_| "arm")?;
            let instance = process.signal.lock().timers.get(TimerId::Posix(id)).unwrap().instance.unwrap();
            let waiter = sched::current().ok_or("scheduler thread")?;
            let observed_blocked = AtomicBool::new(false);
            let info = sched::scope(|scope| -> Result<SigInfo, &'static str> {
                scope
                    .spawn_on(crate::arch::cpu_index(), "timer-wake", || {
                        while waiter.state() != sched::State::Blocked {
                            sched::yield_now();
                        }
                        observed_blocked.store(true, Ordering::Release);
                        process.signal.lock().timers.test_now = Some(base + 35 * MS);
                        PROCS.lock().expire_timer(&process, TimerId::Posix(id), instance, base);
                    })
                    .map_err(|_| "spawn")?;
                me.wait_signal(wanted, None).map_err(|_| "sleeping wait")
            })
            .map_err(|_| "scope")??;
            kassert!(observed_blocked.load(Ordering::Acquire));
            kassert_eq!(i32::from_le_bytes(info.bytes()[20..24].try_into().unwrap()), 3);
            kassert_eq!(overrun(&process, id), Ok(3));
            kassert_eq!(me.blocked(), Blocked::new(wanted));
            delete(&process, id).map_err(|_| "delete")?;
            Ok(())
        })?
    }
);

crate::ktest!(
    fn exec_discards_private_timer_and_retains_user_siginfo() {
        use super::{current_process, current_thread, in_test_process, send_thread};
        use crate::{kassert, kassert_eq};
        use lumen_signal::pending::SenderClass;
        use lumen_signal::{Blocked, SigSet};
        in_test_process(|_| {
            let _held_worker = WORKER_GATE.lock();
            let process = current_process();
            let me = current_thread();
            let wanted = SigSet::of(&[Signal::RTMIN]);
            me.set_blocked(Blocked::new(wanted));
            let id = create(&process, 1, 4, 32, None, me.tid()).map_err(|_| "create")?.id;
            let base = time::now_ns() + 1_000_000_000_000;
            set(&process, TimerId::Posix(id), 10, base, true).map_err(|_| "arm")?;
            let instance = process.signal.lock().timers.get(TimerId::Posix(id)).unwrap().instance.unwrap();
            PROCS.lock().expire_timer(&process, TimerId::Posix(id), instance, base);
            let fake = SigInfo::timer(Signal::RTMIN, id, 123);
            send_thread(None, me.tid(), Some(fake), SenderClass::Other).map_err(|_| "user signal")?;
            process.exec_signals(me.tid());
            kassert_eq!(overrun(&process, id), Err(errno::EINVAL));
            kassert!(!process.signal.lock().pending.any_timer(instance));
            kassert_eq!(me.wait_signal(wanted, Some(time::now_ns())).map_err(|_| "retained user")?, fake);
            kassert!(!process.signal.lock().pending.any(|_| true));
            kassert!(!TIMERS.lock().keys().any(|key| key.1 == process.pid()));
            Ok(())
        })?
    }
);

crate::ktest!(
    fn cpu_itimer_countdown_user_and_prof_semantics() {
        use super::{current_process, current_thread, in_test_process, set_current_action};
        use crate::{kassert, kassert_eq};
        in_test_process(|pid| {
            let _held_worker = WORKER_GATE.lock();
            let process = current_process();
            let me = current_thread();
            let baseline_armed = CPU_ITIMERS_ARMED.load(Ordering::Acquire);
            for sig in [Signal::VTALRM, Signal::PROF] {
                set_current_action(sig, super::KernelSigaction { handler: 0x400000, ..Default::default() });
            }

            // Hold interrupts off across deterministic tick assertions so live
            // timer ticks on this CPU cannot shift remaining counts.
            let _irq = crate::arch::irq::push_off();

            // Invalid `which` values return EINVAL.
            kassert_eq!(get_itimer(&process, -1), Err(errno::EINVAL));
            kassert_eq!(get_itimer(&process, 3), Err(errno::EINVAL));
            kassert_eq!(set_itimer(&process, -1, 0, CPU_TICK_NS), Err(errno::EINVAL));
            kassert_eq!(set_itimer(&process, 3, 0, CPU_TICK_NS), Err(errno::EINVAL));

            // ITIMER_VIRTUAL counts down ONLY on user ticks; system ticks leave it unchanged.
            kassert_eq!(set_itimer(&process, 1, 0, 3 * CPU_TICK_NS), Ok((0, 0)));
            kassert_eq!(CPU_ITIMERS_ARMED.load(Ordering::Acquire), baseline_armed + 1);
            for _ in 0..5 {
                kassert!(!tick_cpu_process(&process, false, CPU_TICK_NS));
            }
            kassert_eq!(get_itimer(&process, 1), Ok((0, 3 * CPU_TICK_NS)));
            kassert!(!tick_cpu_process(&process, true, CPU_TICK_NS));
            kassert!(!tick_cpu_process(&process, true, CPU_TICK_NS));
            kassert_eq!(get_itimer(&process, 1), Ok((0, CPU_TICK_NS)));
            deliver_cpu_timers(&process);
            kassert!(matches!(process.next_signal(me.tid()), super::Delivery::None));
            // Third user tick expires the one-shot ITIMER_VIRTUAL and disarms it.
            kassert!(tick_cpu_process(&process, true, CPU_TICK_NS));
            kassert_eq!(get_itimer(&process, 1), Ok((0, 0)));
            kassert_eq!(CPU_ITIMERS_ARMED.load(Ordering::Acquire), baseline_armed);
            deliver_cpu_timers(&process);
            let super::Delivery::Handler(d) = process.next_signal(me.tid()) else {
                return Err("ITIMER_VIRTUAL did not queue SIGVTALRM");
            };
            kassert_eq!(d.info, SigInfo::new(Signal::VTALRM, general::SI_KERNEL as i32));
            kassert!(!CPU_TIMER_PROCS.lock().contains_key(&pid));
            // Further ticks on a disarmed timer do nothing.
            kassert!(!tick_cpu_process(&process, true, CPU_TICK_NS));

            // Fractional-tick periodic interval preserves phase (value 0.5 ms, interval 1.5 ms).
            kassert_eq!(set_itimer(&process, 1, 1_500_000, 500_000), Ok((0, 0)));
            kassert!(tick_cpu_process(&process, true, CPU_TICK_NS));
            kassert_eq!(get_itimer(&process, 1), Ok((1_500_000, 1_000_000)));
            deliver_cpu_timers(&process);
            kassert!(matches!(
                process.next_signal(me.tid()),
                super::Delivery::Handler(d) if d.info == SigInfo::new(Signal::VTALRM, general::SI_KERNEL as i32)
            ));
            kassert!(tick_cpu_process(&process, true, CPU_TICK_NS));
            kassert_eq!(get_itimer(&process, 1), Ok((1_500_000, 1_500_000)));
            deliver_cpu_timers(&process);
            kassert!(matches!(process.next_signal(me.tid()), super::Delivery::Handler(_)));
            kassert!(!tick_cpu_process(&process, true, CPU_TICK_NS));
            kassert_eq!(get_itimer(&process, 1), Ok((1_500_000, 500_000)));
            kassert!(tick_cpu_process(&process, true, CPU_TICK_NS));
            kassert_eq!(get_itimer(&process, 1), Ok((1_500_000, 1_000_000)));
            deliver_cpu_timers(&process);
            kassert!(matches!(process.next_signal(me.tid()), super::Delivery::Handler(_)));

            // Sub-tick periodic interval (0.25 ms) never disarms on a 1 ms tick.
            kassert_eq!(set_itimer(&process, 1, 250_000, 250_000), Ok((1_500_000, 1_000_000)));
            kassert!(tick_cpu_process(&process, true, CPU_TICK_NS));
            kassert_eq!(get_itimer(&process, 1), Ok((250_000, 250_000)));
            deliver_cpu_timers(&process);
            kassert!(matches!(process.next_signal(me.tid()), super::Delivery::Handler(_)));

            // Disarming clears interval even when new interval is nonzero, and
            // preserves an already-pending SIGVTALRM.
            kassert!(tick_cpu_process(&process, true, CPU_TICK_NS));
            deliver_cpu_timers(&process);
            kassert_eq!(set_itimer(&process, 1, 999_000, 0), Ok((250_000, 250_000)));
            kassert_eq!(get_itimer(&process, 1), Ok((0, 0)));
            kassert!(matches!(
                process.next_signal(me.tid()),
                super::Delivery::Handler(d) if d.info.signal() == Signal::VTALRM
            ));

            // ITIMER_PROF counts down on BOTH user and system ticks.
            kassert_eq!(set_itimer(&process, 2, 0, 3 * CPU_TICK_NS), Ok((0, 0)));
            kassert!(!tick_cpu_process(&process, true, CPU_TICK_NS));
            kassert!(!tick_cpu_process(&process, false, CPU_TICK_NS));
            kassert_eq!(get_itimer(&process, 2), Ok((0, CPU_TICK_NS)));
            kassert!(tick_cpu_process(&process, false, CPU_TICK_NS));
            kassert_eq!(get_itimer(&process, 2), Ok((0, 0)));
            deliver_cpu_timers(&process);
            let super::Delivery::Handler(d) = process.next_signal(me.tid()) else {
                return Err("ITIMER_PROF did not queue SIGPROF");
            };
            kassert_eq!(d.info, SigInfo::new(Signal::PROF, general::SI_KERNEL as i32));

            // Both armed together: system tick decrements only PROF; user tick
            // can expire both simultaneously and deliver both signals.
            kassert_eq!(set_itimer(&process, 1, 0, CPU_TICK_NS), Ok((0, 0)));
            kassert_eq!(set_itimer(&process, 2, 0, 2 * CPU_TICK_NS), Ok((0, 0)));
            kassert!(!tick_cpu_process(&process, false, CPU_TICK_NS));
            kassert_eq!(get_itimer(&process, 1), Ok((0, CPU_TICK_NS)));
            kassert_eq!(get_itimer(&process, 2), Ok((0, CPU_TICK_NS)));
            kassert!(tick_cpu_process(&process, true, CPU_TICK_NS));
            deliver_cpu_timers(&process);
            let mut got = [false, false];
            for _ in 0..2 {
                let super::Delivery::Handler(d) = process.next_signal(me.tid()) else {
                    return Err("simultaneous expiry missed a signal");
                };
                if d.info.signal() == Signal::VTALRM {
                    got[0] = true;
                } else if d.info.signal() == Signal::PROF {
                    got[1] = true;
                }
            }
            kassert_eq!(got, [true, true]);

            // execve preserves both ITIMER_VIRTUAL and ITIMER_PROF; fork does
            // not inherit them; exit clears both and restores armed count.
            kassert_eq!(set_itimer(&process, 1, 4 * CPU_TICK_NS, 2 * CPU_TICK_NS), Ok((0, 0)));
            kassert_eq!(set_itimer(&process, 2, 5 * CPU_TICK_NS, 3 * CPU_TICK_NS), Ok((0, 0)));
            kassert_eq!(CPU_ITIMERS_ARMED.load(Ordering::Acquire), baseline_armed + 2);
            let forked = process.signal.lock().fork_copy();
            kassert_eq!(forked.timers.virt.get(), (0, 0));
            kassert_eq!(forked.timers.prof.get(), (0, 0));
            drop(forked);
            kassert_eq!(CPU_ITIMERS_ARMED.load(Ordering::Acquire), baseline_armed + 2);
            process.exec_signals(me.tid());
            kassert_eq!(get_itimer(&process, 1), Ok((4 * CPU_TICK_NS, 2 * CPU_TICK_NS)));
            kassert_eq!(get_itimer(&process, 2), Ok((5 * CPU_TICK_NS, 3 * CPU_TICK_NS)));
            process.signal.lock().timers.clear(pid, true);
            kassert_eq!(get_itimer(&process, 1), Ok((0, 0)));
            kassert_eq!(get_itimer(&process, 2), Ok((0, 0)));
            kassert!(!CPU_TIMER_PROCS.lock().contains_key(&pid));
            kassert_eq!(CPU_ITIMERS_ARMED.load(Ordering::Acquire), baseline_armed);
            Ok(())
        })?
    }
);

crate::ktest!(
    fn cpu_itimer_live_tick_delivers_sigprof() {
        use super::{current_process, current_thread, in_test_process};
        use crate::kassert_eq;
        use lumen_signal::{Blocked, SigSet};
        in_test_process(|_| {
            let process = current_process();
            let me = current_thread();
            let wanted = SigSet::of(&[Signal::PROF]);
            me.set_blocked(Blocked::new(wanted));
            // 2 ms periodic ITIMER_PROF driven by real sched::tick system ticks
            // and delivered by the live `timers` worker thread.
            kassert_eq!(set_itimer(&process, 2, 2 * CPU_TICK_NS, 2 * CPU_TICK_NS), Ok((0, 0)));
            for _ in 0..2 {
                let info = loop {
                    match me.wait_signal(wanted, Some(time::now_ns())) {
                        Ok(info) => break info,
                        Err(errno::EAGAIN) => core::hint::spin_loop(),
                        Err(_) => return Err("unexpected wait_signal error"),
                    }
                };
                kassert_eq!(info, SigInfo::new(Signal::PROF, general::SI_KERNEL as i32));
            }
            let _ = set_itimer(&process, 2, 0, 0).map_err(|_| "disarm")?;
            kassert_eq!(get_itimer(&process, 2), Ok((0, 0)));
            Ok(())
        })?
    }
);
