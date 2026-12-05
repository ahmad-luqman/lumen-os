//! Event kinds, numbered in one place: the kernel's `trace::Kind` takes its
//! values from here, and apps (X-ray, through `lumen-app-api`) decode the
//! events they read with the same numbers and layouts, so the two can't
//! disagree. Which ring each kind goes to is [`stream_of`]; a reader names
//! a ring by its [`Stream`].
//!
//! Pinned by the tests below: every kind's number, the streams' numbers and
//! [`stream_of`], [`ThreadState`]'s numbers, and the layouts of the kinds X-ray
//! reads ([`Switch`], [`RunQueue`], [`Irq`], [`LockWait`]): `args()` is what
//! the kernel records, `decode` reads an [`Event`] back (`None` for another
//! kind, an unknown op or state, or a field past its range). The other
//! kinds' arguments are described on their constants, not typed.

use crate::Event;

/// A boot phase ended (main ring). `args[0]`: the phase's number.
pub const BOOT_PHASE: u16 = 1;
/// A CPU exception, or a device interrupt nothing handles (main ring).
/// `args`: vector, rip, error code.
pub const EXCEPTION: u16 = 2;
/// A log line (main ring). `args`: level (1 error .. 5 trace), the tag's
/// first 8 bytes little-endian.
pub const LOG: u16 = 3;
/// A panic is being reported (main ring). `args[0]`: the source line.
pub const PANIC: u16 = 4;
/// The scheduler switched threads (main ring): [`Switch`].
pub const SWITCH: u16 = 5;
/// A run queue changed (X-ray ring): [`RunQueue`].
pub const RUN_QUEUE: u16 = 6;
/// A device interrupt a handler took (X-ray ring): [`Irq`].
pub const IRQ: u16 = 7;
/// A lock had to wait (X-ray ring): [`LockWait`].
pub const LOCK_WAIT: u16 = 8;
/// A Linux syscall completed (Linux ring): [`Syscall`].
pub const SYSCALL: u16 = 9;
/// A ring-3 page fault was handled (Linux ring): [`PageFault`].
pub const PAGE_FAULT: u16 = 10;
/// A futex wait finished (Linux ring): [`FutexWait`].
pub const FUTEX_WAIT: u16 = 11;
/// Recorded by in-kernel tests.
pub const TEST: u16 = 0xff;

/// Which of a CPU's trace rings: the `Trace` capability's `stream`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Stream {
    /// 0: the main ring (boot phases, exceptions, logs, panics, switches).
    Main = 0,
    /// 1: the X-ray ring (run queues, device interrupts, lock waits).
    Xray = 1,
    /// 2: the Linux ring (syscalls, ring-3 page faults, futex waits).
    Linux = 2,
}

impl TryFrom<u32> for Stream {
    type Error = u32;

    fn try_from(raw: u32) -> Result<Self, u32> {
        match raw {
            0 => Ok(Stream::Main),
            1 => Ok(Stream::Xray),
            2 => Ok(Stream::Linux),
            other => Err(other),
        }
    }
}

/// The ring a kind is recorded in: X-ray kinds in [`Stream::Xray`], Linux
/// workload kinds in [`Stream::Linux`], every other (unknown numbers too) in
/// [`Stream::Main`].
pub const fn stream_of(kind: u16) -> Stream {
    match kind {
        RUN_QUEUE | IRQ | LOCK_WAIT => Stream::Xray,
        SYSCALL | PAGE_FAULT | FUTEX_WAIT => Stream::Linux,
        _ => Stream::Main,
    }
}

/// A thread's state, as a [`Switch`] records the previous thread's (the
/// kernel's `sched::State` takes its numbers from here).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum ThreadState {
    /// Waiting for a turn (preempted or yielding; or the idle thread).
    Ready = 0,
    Running = 1,
    /// Waiting for a deadline.
    Sleeping = 2,
    /// Waiting on a wait queue.
    Blocked = 3,
    /// Finished.
    Dead = 4,
}

impl ThreadState {
    pub const ALL: [ThreadState; 5] =
        [ThreadState::Ready, ThreadState::Running, ThreadState::Sleeping, ThreadState::Blocked, ThreadState::Dead];
}

impl TryFrom<u64> for ThreadState {
    type Error = u64;

    fn try_from(raw: u64) -> Result<Self, u64> {
        ThreadState::ALL.into_iter().find(|&s| s as u64 == raw).ok_or(raw)
    }
}

/// [`SWITCH`]: a CPU switched from thread `from` to thread `to`, `from`
/// leaving in `state`; in that CPU's main ring. `args`: `[from, to, state,
/// 0]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Switch {
    pub from: u64,
    pub to: u64,
    /// The previous thread's state: ready when preempted or yielding, or
    /// sleeping, blocked, dead.
    pub state: ThreadState,
}

impl Switch {
    pub const KIND: u16 = SWITCH;

    pub fn args(&self) -> [u64; 4] {
        [self.from, self.to, self.state as u64, 0]
    }

    pub fn decode(e: &Event) -> Option<Switch> {
        if e.kind != Self::KIND {
            return None;
        }
        Some(Switch { from: e.args[0], to: e.args[1], state: ThreadState::try_from(e.args[2]).ok()? })
    }
}

/// What happened to a run queue.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum RunQueueOp {
    /// A thread was queued.
    Enqueue = 1,
    /// A thread was taken off to run.
    Dequeue = 2,
}

impl TryFrom<u64> for RunQueueOp {
    type Error = u64;

    fn try_from(raw: u64) -> Result<Self, u64> {
        match raw {
            1 => Ok(RunQueueOp::Enqueue),
            2 => Ok(RunQueueOp::Dequeue),
            other => Err(other),
        }
    }
}

/// [`RUN_QUEUE`]: CPU `cpu`'s run queue changed. Recorded into that CPU's
/// X-ray ring (by whichever CPU changed it), so `cpu` is also the ring's.
/// `args`: `[cpu, len, thread, op]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RunQueue {
    /// The queue's (and the ring's) CPU.
    pub cpu: u16,
    /// Its length after the change.
    pub len: u64,
    /// The thread queued or taken off.
    pub thread: u64,
    pub op: RunQueueOp,
}

impl RunQueue {
    pub const KIND: u16 = RUN_QUEUE;

    pub fn args(&self) -> [u64; 4] {
        [u64::from(self.cpu), self.len, self.thread, self.op as u64]
    }

    pub fn decode(e: &Event) -> Option<RunQueue> {
        if e.kind != Self::KIND {
            return None;
        }
        let [cpu, len, thread, op] = e.args;
        Some(RunQueue { cpu: u16::try_from(cpu).ok()?, len, thread, op: RunQueueOp::try_from(op).ok()? })
    }
}

/// [`IRQ`]: a device interrupt a handler took, on the CPU whose X-ray ring
/// it is in. `args`: `[vector, rip, 0, 0]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Irq {
    pub vector: u8,
    /// Where the CPU was when it came.
    pub rip: u64,
}

impl Irq {
    pub const KIND: u16 = IRQ;

    pub fn args(&self) -> [u64; 4] {
        [u64::from(self.vector), self.rip, 0, 0]
    }

    pub fn decode(e: &Event) -> Option<Irq> {
        if e.kind != Self::KIND {
            return None;
        }
        Some(Irq { vector: u8::try_from(e.args[0]).ok()?, rip: e.args[1] })
    }
}

/// [`LOCK_WAIT`]: a lock had to wait, on the CPU whose X-ray ring it is in.
/// `args`: `[lock, spins, waited, line]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LockWait {
    /// The lock's address.
    pub lock: u64,
    /// How many times it found the lock held before taking it (at least 1).
    pub spins: u64,
    /// TSC ticks from first finding it held to taking it.
    pub waited: u64,
    /// The line of the `lock` call (its file isn't recorded).
    pub line: u32,
}

impl LockWait {
    pub const KIND: u16 = LOCK_WAIT;

    pub fn args(&self) -> [u64; 4] {
        [self.lock, self.spins, self.waited, u64::from(self.line)]
    }

    pub fn decode(e: &Event) -> Option<LockWait> {
        if e.kind != Self::KIND {
            return None;
        }
        let [lock, spins, waited, line] = e.args;
        Some(LockWait { lock, spins, waited, line: u32::try_from(line).ok()? })
    }
}

/// [`SYSCALL`]: a Linux syscall completed in process `e.pid` (thread `tid`),
/// recorded in this CPU's Linux ring. `args`: `[nr, ret as u64, ticks, tid]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Syscall {
    /// Linux x86-64 syscall number.
    pub nr: u64,
    /// Syscall return value (negative for `-errno`).
    pub ret: i64,
    /// Duration in TSC ticks, measured from the first entry across restarts.
    pub ticks: u64,
    /// Calling Linux thread id (tid).
    pub tid: u32,
}

impl Syscall {
    pub const KIND: u16 = SYSCALL;

    pub fn args(&self) -> [u64; 4] {
        [self.nr, self.ret as u64, self.ticks, u64::from(self.tid)]
    }

    pub fn decode(e: &Event) -> Option<Syscall> {
        if e.kind != Self::KIND {
            return None;
        }
        let [nr, ret, ticks, tid] = e.args;
        Some(Syscall { nr, ret: ret as i64, ticks, tid: u32::try_from(tid).ok()? })
    }
}

/// How a ring-3 `#PF` was resolved or failed (`PAGE_FAULT` args[1] upper 32 bits).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum FaultOutcome {
    /// Fresh zero-filled or shared anonymous page.
    Anon = 1,
    /// File-backed page fault (or shared file dirty promotion).
    File = 2,
    /// Copy-on-write split (or sole-owner private promotion).
    Cow = 3,
    /// Demand stack growth below `stack_committed`.
    Stack = 4,
    /// PTE already allowed the access (stale TLB refresh).
    Spurious = 5,
    /// Invalid access (`SIGSEGV`).
    Segv = 6,
    /// File-backed bus error (`SIGBUS`).
    Bus = 7,
    /// The fault hit out-of-memory, recorded before `oom::recover` (which may
    /// resolve or end the fault differently).
    Oom = 8,
}

impl FaultOutcome {
    pub const COUNT: usize = 8;

    pub const ALL: [FaultOutcome; Self::COUNT] = [
        FaultOutcome::Anon,
        FaultOutcome::File,
        FaultOutcome::Cow,
        FaultOutcome::Stack,
        FaultOutcome::Spurious,
        FaultOutcome::Segv,
        FaultOutcome::Bus,
        FaultOutcome::Oom,
    ];

    /// 0-based index (`0..COUNT`) for per-outcome counter arrays.
    pub const fn index(self) -> usize {
        self as usize - 1
    }

    /// Canonical name shown in trace logs and X-ray's Linux view.
    pub const fn name(self) -> &'static str {
        match self {
            FaultOutcome::Anon => "Anon",
            FaultOutcome::File => "File",
            FaultOutcome::Cow => "Cow",
            FaultOutcome::Stack => "Stack",
            FaultOutcome::Spurious => "Spurious",
            FaultOutcome::Segv => "Segv",
            FaultOutcome::Bus => "Bus",
            FaultOutcome::Oom => "Oom",
        }
    }
}

const _: () = {
    let mut i = 0;
    while i < FaultOutcome::ALL.len() {
        assert!(FaultOutcome::ALL[i].index() == i);
        i += 1;
    }
};

impl TryFrom<u64> for FaultOutcome {
    type Error = u64;

    fn try_from(raw: u64) -> Result<Self, u64> {
        let idx = usize::try_from(raw).ok().and_then(|n| n.checked_sub(1)).ok_or(raw)?;
        Self::ALL.get(idx).copied().ok_or(raw)
    }
}

/// How a handled user-space `#PF` was resolved (the non-failure subset of
/// [`FaultOutcome`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Resolution {
    /// Fresh zero-filled or shared anonymous page.
    Anon,
    /// File-backed page fault (or shared file dirty promotion).
    File,
    /// Copy-on-write split (or sole-owner private promotion).
    Cow,
    /// Demand stack growth below `stack_committed`.
    Stack,
    /// PTE already allowed the access (stale TLB refresh).
    Spurious,
}

impl Resolution {
    pub const ALL: [Resolution; 5] =
        [Resolution::Anon, Resolution::File, Resolution::Cow, Resolution::Stack, Resolution::Spurious];

    /// Map this resolution to its trace [`FaultOutcome`].
    pub const fn outcome(self) -> FaultOutcome {
        match self {
            Resolution::Anon => FaultOutcome::Anon,
            Resolution::File => FaultOutcome::File,
            Resolution::Cow => FaultOutcome::Cow,
            Resolution::Stack => FaultOutcome::Stack,
            Resolution::Spurious => FaultOutcome::Spurious,
        }
    }
}

impl From<Resolution> for FaultOutcome {
    fn from(res: Resolution) -> Self {
        res.outcome()
    }
}

/// [`PAGE_FAULT`]: a ring-3 `#PF` handled in process `e.pid`, recorded in
/// this CPU's Linux ring. `args`: `[cr2, err | outcome << 32, rip, ticks]`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageFault {
    /// Faulting virtual address (`CR2`).
    pub cr2: u64,
    /// Architectural x86-64 `#PF` error code.
    pub err: u32,
    /// Resolution or failure outcome.
    pub outcome: FaultOutcome,
    /// Faulting user instruction pointer (`RIP`).
    pub rip: u64,
    /// Handling duration in TSC ticks.
    pub ticks: u64,
}

impl PageFault {
    pub const KIND: u16 = PAGE_FAULT;

    pub fn args(&self) -> [u64; 4] {
        [self.cr2, u64::from(self.err) | (u64::from(self.outcome as u8) << 32), self.rip, self.ticks]
    }

    pub fn decode(e: &Event) -> Option<PageFault> {
        if e.kind != Self::KIND {
            return None;
        }
        let [cr2, packed, rip, ticks] = e.args;
        let err = packed as u32;
        let outcome = FaultOutcome::try_from(packed >> 32).ok()?;
        Some(PageFault { cr2, err, outcome, rip, ticks })
    }
}

/// [`FUTEX_WAIT`]: a futex wait returned from its wait queue in process
/// `e.pid`, recorded in this CPU's Linux ring.
/// `args`: `[uaddr, ticks, result as u64, op]`.
///
/// `result` is `0` when woken, `-ETIMEDOUT` on timeout, `-EAGAIN` on value
/// mismatch after a spurious wake, `-EFAULT` if re-reading the user futex word
/// after a spurious wake faults, or `-EINTR` when interrupted by a signal
/// (never `-ERESTARTSYS`; a restarted wait records one interrupted wait
/// followed by the resumed wait).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FutexWait {
    /// User-space futex word address.
    pub uaddr: u64,
    /// Time spent waiting in TSC ticks.
    pub ticks: u64,
    /// Result (`0` when woken, or negative `-errno`: `-ETIMEDOUT`, `-EAGAIN`, `-EFAULT`, `-EINTR`).
    pub result: i64,
    /// Raw Linux `futex(2)` operation word.
    pub op: u32,
}

impl FutexWait {
    pub const KIND: u16 = FUTEX_WAIT;

    pub fn args(&self) -> [u64; 4] {
        [self.uaddr, self.ticks, self.result as u64, u64::from(self.op)]
    }

    pub fn decode(e: &Event) -> Option<FutexWait> {
        if e.kind != Self::KIND {
            return None;
        }
        let [uaddr, ticks, result, op] = e.args;
        Some(FutexWait { uaddr, ticks, result: result as i64, op: u32::try_from(op).ok()? })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(kind: u16, args: [u64; 4]) -> Event {
        Event { kind, args, ..Event::default() }
    }

    #[test]
    fn kinds_have_their_numbers() {
        // The numbers are an interface (apps decode them): pinned.
        assert_eq!(
            [
                BOOT_PHASE, EXCEPTION, LOG, PANIC, SWITCH, RUN_QUEUE, IRQ, LOCK_WAIT, SYSCALL, PAGE_FAULT, FUTEX_WAIT,
                TEST
            ],
            [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0xff]
        );
    }

    #[test]
    fn streams_and_routing_are_pinned() {
        assert_eq!([Stream::Main as u32, Stream::Xray as u32, Stream::Linux as u32], [0, 1, 2]);
        assert_eq!(Stream::try_from(0), Ok(Stream::Main));
        assert_eq!(Stream::try_from(1), Ok(Stream::Xray));
        assert_eq!(Stream::try_from(2), Ok(Stream::Linux));
        assert_eq!(Stream::try_from(3), Err(3));
        for k in [BOOT_PHASE, EXCEPTION, LOG, PANIC, SWITCH, TEST, 0, 12, 0x1234] {
            assert_eq!(stream_of(k), Stream::Main, "kind {k}");
        }
        for k in [RUN_QUEUE, IRQ, LOCK_WAIT] {
            assert_eq!(stream_of(k), Stream::Xray, "kind {k}");
        }
        for k in [SYSCALL, PAGE_FAULT, FUTEX_WAIT] {
            assert_eq!(stream_of(k), Stream::Linux, "kind {k}");
        }
    }

    #[test]
    fn switch_layout_and_thread_states_are_pinned() {
        assert_eq!(ThreadState::ALL.map(|s| s as u8), [0, 1, 2, 3, 4]);
        let sw = Switch { from: 7, to: 9, state: ThreadState::Blocked };
        assert_eq!(sw.args(), [7, 9, 3, 0]);
        assert_eq!(Switch::decode(&event(SWITCH, sw.args())), Some(sw));
        for s in ThreadState::ALL {
            let sw = Switch { state: s, ..sw };
            assert_eq!(Switch::decode(&event(SWITCH, sw.args())), Some(sw));
        }
        assert_eq!(Switch::decode(&event(SWITCH, [7, 9, 5, 0])), None, "no such state");
        assert_eq!(Switch::decode(&event(RUN_QUEUE, sw.args())), None);
    }

    #[test]
    fn run_queue_layout_round_trips() {
        let rq = RunQueue { cpu: 3, len: 2, thread: 41, op: RunQueueOp::Dequeue };
        assert_eq!(rq.args(), [3, 2, 41, 2]);
        assert_eq!(RunQueue::decode(&event(RUN_QUEUE, rq.args())), Some(rq));
        let rq = RunQueue { op: RunQueueOp::Enqueue, ..rq };
        assert_eq!(rq.args()[3], 1);
        assert_eq!(RunQueue::decode(&event(RUN_QUEUE, rq.args())), Some(rq));
        // Another kind, an unknown op, a CPU past u16: not a RunQueue.
        assert_eq!(RunQueue::decode(&event(IRQ, rq.args())), None);
        assert_eq!(RunQueue::decode(&event(RUN_QUEUE, [3, 2, 41, 3])), None);
        assert_eq!(RunQueue::decode(&event(RUN_QUEUE, [1 << 16, 2, 41, 1])), None);
        assert_eq!(RunQueueOp::try_from(0), Err(0));
    }

    #[test]
    fn irq_layout_round_trips() {
        let irq = Irq { vector: 0x54, rip: 0xffff_ffff_8000_1234 };
        assert_eq!(irq.args(), [0x54, 0xffff_ffff_8000_1234, 0, 0]);
        assert_eq!(Irq::decode(&event(IRQ, irq.args())), Some(irq));
        assert_eq!(Irq::decode(&event(IRQ, [0x100, 0, 0, 0])), None);
        assert_eq!(Irq::decode(&event(LOCK_WAIT, irq.args())), None);
    }

    #[test]
    fn lock_wait_layout_round_trips() {
        let w = LockWait { lock: 0xffff_8000_0010_0000, spins: 7, waited: 1234, line: 321 };
        assert_eq!(w.args(), [0xffff_8000_0010_0000, 7, 1234, 321]);
        assert_eq!(LockWait::decode(&event(LOCK_WAIT, w.args())), Some(w));
        assert_eq!(LockWait::decode(&event(LOCK_WAIT, [0, 1, 1, 1 << 32])), None);
        assert_eq!(LockWait::decode(&event(RUN_QUEUE, w.args())), None);
    }

    #[test]
    fn syscall_layout_round_trips() {
        let sc = Syscall { nr: 110, ret: -11, ticks: 5432, tid: 17 };
        assert_eq!(sc.args(), [110, (-11i64) as u64, 5432, 17]);
        assert_eq!(Syscall::decode(&event(SYSCALL, sc.args())), Some(sc));
        assert_eq!(Syscall::decode(&event(SYSCALL, [110, 0, 1, 1 << 32])), None);
        assert_eq!(Syscall::decode(&event(PAGE_FAULT, sc.args())), None);
    }

    #[test]
    fn page_fault_layout_and_outcomes_are_pinned() {
        assert_eq!(FaultOutcome::ALL.map(|o| o as u8), [1, 2, 3, 4, 5, 6, 7, 8]);
        assert_eq!(
            FaultOutcome::ALL.map(|o| o.name()),
            ["Anon", "File", "Cow", "Stack", "Spurious", "Segv", "Bus", "Oom"]
        );
        for o in FaultOutcome::ALL {
            let pf = PageFault { cr2: 0x7f00_0000_1234, err: 0x7, outcome: o, rip: 0x40_1000, ticks: 888 };
            assert_eq!(pf.args(), [0x7f00_0000_1234, 0x7 | (u64::from(o as u8) << 32), 0x40_1000, 888]);
            assert_eq!(PageFault::decode(&event(PAGE_FAULT, pf.args())), Some(pf));
        }
        assert_eq!(PageFault::decode(&event(PAGE_FAULT, [0, 0x7, 0, 0])), None, "outcome 0 invalid");
        assert_eq!(PageFault::decode(&event(PAGE_FAULT, [0, 0x7 | (9 << 32), 0, 0])), None, "outcome 9 invalid");
        // High bits in the outcome half are rejected; full 32-bit error code survives.
        assert_eq!(
            PageFault::decode(&event(PAGE_FAULT, [0, 0x7 | (1 << 32) | (1 << 40), 0, 0])),
            None,
            "high bits in outcome rejected"
        );
        let full_err = PageFault { cr2: 0x1000, err: u32::MAX, outcome: FaultOutcome::Oom, rip: 0x2000, ticks: 7 };
        assert_eq!(PageFault::decode(&event(PAGE_FAULT, full_err.args())), Some(full_err));
        assert_eq!(PageFault::decode(&event(SYSCALL, [0, 0x7 | (1 << 32), 0, 0])), None);
    }

    #[test]
    fn resolution_maps_to_fault_outcome() {
        assert_eq!(
            Resolution::ALL.map(FaultOutcome::from),
            [FaultOutcome::Anon, FaultOutcome::File, FaultOutcome::Cow, FaultOutcome::Stack, FaultOutcome::Spurious,]
        );
    }

    #[test]
    fn futex_wait_layout_round_trips() {
        let fw = FutexWait { uaddr: 0x7fff_1000, ticks: 9001, result: -110, op: 0x80 };
        assert_eq!(fw.args(), [0x7fff_1000, 9001, (-110i64) as u64, 0x80]);
        assert_eq!(FutexWait::decode(&event(FUTEX_WAIT, fw.args())), Some(fw));
        assert_eq!(FutexWait::decode(&event(FUTEX_WAIT, [0x1000, 1, 0, 1 << 32])), None);
        assert_eq!(FutexWait::decode(&event(SYSCALL, fw.args())), None);
    }
}
