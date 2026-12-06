//! Process-tree ownership and atomic identity/lifetime transitions.

use super::signal::{ThreadInit, ThreadSignals, user_noinfo_siginfo};
use super::*;
use lumen_signal::pending::{SenderClass, SigInfo};

type SendResult = Result<Option<lumen_signal::pending::Enqueued>, u32>;
type SendChange = Option<(lumen_proc::StateChange, lumen_proc::WaitStatus)>;

/// Every process by pid and every user thread by tid, with the process
/// tree (`PROCS`). Its methods are the only writers of its fields.
pub(super) struct ProcTable {
    tree: ProcTree,
    /// Live processes and zombies, by pid.
    procs: BTreeMap<u32, Arc<Process>>,
    /// Live user threads, by tid.
    threads: BTreeMap<u32, Arc<UserThread>>,
}

pub(super) struct WaitResult {
    pub ready: lumen_proc::WaitReady,
    pub gone: Option<Arc<Process>>,
    pub ticks: [u64; 2],
    pub uid: u32,
}

impl ProcTable {
    /// `commit_creds` clears every thread's parent-death signal in Lumen.
    pub(super) fn clear_pdeath_signals(&self, process: &Process) {
        for thread in self.threads.values().filter(|t| core::ptr::eq(t.process().as_ref(), process)) {
            thread.set_pdeath_signal(None);
        }
        process.set_exited_leader_pdeath(None);
    }

    pub(super) fn with_tty_processes<R>(
        &mut self,
        f: impl FnOnce(&mut ProcTree, &BTreeMap<u32, Arc<Process>>) -> R,
    ) -> R {
        f(&mut self.tree, &self.procs)
    }
    pub(super) const fn new(max_pid: u32) -> Self {
        Self { tree: ProcTree::new(max_pid), procs: BTreeMap::new(), threads: BTreeMap::new() }
    }
    pub(super) fn live_process_count(&self) -> usize {
        self.procs.keys().filter(|&&pid| !matches!(self.tree.state(pid), Some(ProcState::Zombie(_)))).count()
    }
    /// Check clone eligibility and `RLIMIT_NPROC` in one order for `fork_current`,
    /// `link_child` and `link_thread`: `EINTR` (exiting/fatal), `ERESTARTNOINTR`
    /// (exec/stop/pending signal), or `EAGAIN` (`RLIMIT_NPROC` exceeded).
    pub(super) fn check_nproc(&self, process: &Process, signal: &SignalState) -> Result<(), u32> {
        signal.check_clone()?;
        let c = process.creds();
        let limit = signal.rlimits.nproc().soft();
        if limit == u64::MAX || c.may_fork(0, 0) {
            return Ok(());
        }
        let count = process.creds.lock().tasks.load(Ordering::Relaxed);
        if !c.may_fork(count, limit) {
            return Err(errno::EAGAIN);
        }
        Ok(())
    }
    #[cfg(feature = "ktest")]
    pub(super) fn nproc_task_count(&self) -> usize {
        self.tree.nproc_task_count()
    }

    pub(super) fn process_time(&self, pid: u32) -> [u64; 2] {
        let Some(process) = self.procs.get(&pid) else { return [0; 2] };
        let mut ticks = process.dead_ticks.each_ref().map(|t| t.load(Ordering::Relaxed));
        for thread in self.threads.values().filter(|t| t.process().pid() == pid) {
            if let Some(kernel) = thread.scheduler_thread() {
                let live = kernel.cpu_time();
                for i in 0..2 {
                    ticks[i] = ticks[i].saturating_add(live[i]);
                }
            }
        }
        ticks
    }

    pub(super) fn priority(&self, caller: &UserThread, which: i32, who: i32, nice: Option<i32>) -> Result<u64, u32> {
        if !(0..=2).contains(&which) {
            return Err(errno::EINVAL);
        }
        let group = if which == 1 && who == 0 {
            self.tree.getpgid(caller.process().pid(), 0).map_err(tree_errno)? as i32
        } else {
            who
        };
        let matches = |tid: u32, pid: u32| match which {
            0 => tid == if who == 0 { caller.tid() } else { who as u32 },
            1 => self.tree.getpgid(caller.process().pid(), pid as i32).ok() == Some(group as u32),
            _ => self.procs.get(&pid).is_some_and(|p| {
                p.creds().uids().real == if who == 0 { caller.process().creds().uids().real } else { who as u32 }
            }),
        };
        let c = crate::vfs::cred::current();
        let checked_nice = |target: &Process, old: i8, nice: i32| -> Result<i8, u32> {
            let nice = nice.clamp(-20, 19) as i8;
            if !c.may_renice(&target.creds()) {
                return Err(errno::EPERM);
            }
            if nice < old
                && !c.capable(lumen_cred::CAP_SYS_NICE)
                && (20 - i32::from(nice)) as u64 > target.signal.lock().rlimits.get(RlimitKind::Nice).soft()
            {
                return Err(errno::EACCES);
            }
            Ok(nice)
        };
        let mut best = None;
        let mut last_error = None;
        for (&tid, thread) in &self.threads {
            if matches(tid, thread.process().pid())
                && let Some(kernel) = thread.scheduler_thread()
            {
                if let Some(nice) = nice {
                    match checked_nice(thread.process(), kernel.nice(), nice) {
                        Ok(nice) => kernel.set_nice(i32::from(nice)),
                        Err(e) => {
                            last_error = Some(e);
                            continue;
                        }
                    }
                }
                let value = (20 - i32::from(kernel.nice())) as u64;
                best = Some(best.unwrap_or(0).max(value));
            }
        }
        // Snapshot the retained leader's nice before taking any other lock.
        for (&pid, process) in &self.procs {
            if !matches(pid, pid) {
                continue;
            }
            let old = *process.exited_leader_nice.lock();
            if let Some(old) = old {
                let value = if let Some(nice) = nice {
                    match checked_nice(process, old, nice) {
                        Ok(nice) => {
                            *process.exited_leader_nice.lock() = Some(nice);
                            nice
                        }
                        Err(e) => {
                            last_error = Some(e);
                            continue;
                        }
                    }
                } else {
                    old
                };
                best = Some(best.unwrap_or(0).max((20 - i32::from(value)) as u64));
            }
        }
        match last_error {
            Some(e) => Err(e),
            None => best.ok_or(errno::ESRCH),
        }
    }

    /// Record a successful single-threaded exec in the process tree.
    pub(super) fn exec(&mut self, pid: u32) {
        self.tree.exec(pid).expect("exec of a live process");
    }
    pub(super) fn parent(&self, pid: u32) -> u32 {
        self.tree.parent(pid).expect("live process in tree").unwrap_or(0)
    }
    pub(super) fn lookup(&self, pid: u32) -> Option<Arc<Process>> {
        self.procs.get(&pid).cloned()
    }
    pub(super) fn contains_arc(&self, pid: u32, target: &Arc<Process>) -> bool {
        self.procs.get(&pid).is_some_and(|p| Arc::ptr_eq(p, target))
    }
    #[cfg(feature = "ktest")]
    pub(super) fn set_last_pid_for_test(&mut self, last: u32) -> u32 {
        self.tree.set_last_pid_for_test(last)
    }
    pub(super) fn lookup_thread(&self, tid: u32) -> Option<Arc<UserThread>> {
        self.threads.get(&tid).cloned()
    }

    pub(super) fn thread_exists(&self, tid: u32) -> bool {
        self.threads.get(&tid).is_some_and(|t| !t.is_exiting())
    }
    pub(super) fn active_pids(&self) -> Vec<u32> {
        self.procs.keys().copied().filter(|&pid| pid != INIT_PID).collect()
    }
    pub(super) fn proc_count(&self) -> usize {
        self.procs.len()
    }
    /// Append live non-init, non-zombie processes into `out` without allocating
    /// under `PROCS`. Returns `Some(total)` if `out.capacity()` was too small
    /// (caller should reserve and retry), or `None` on success.
    pub(super) fn live_processes_into(&self, out: &mut Vec<(u32, Arc<Process>)>) -> Option<usize> {
        let mut live_count = 0usize;
        for (&pid, proc) in &self.procs {
            if pid == INIT_PID || matches!(self.tree.state(pid), Some(ProcState::Zombie(_))) {
                continue;
            }
            live_count += 1;
            if out.len() < out.capacity() {
                out.push((pid, Arc::clone(proc)));
            }
        }
        if live_count > out.capacity() {
            Some(live_count)
        } else {
            debug_assert!(out.capacity() >= live_count);
            None
        }
    }
    pub(super) fn has_extra_threads(&self, pid: u32) -> bool {
        !self.tree.threads(pid).is_empty()
    }
    pub(super) fn setsid(&mut self, caller: u32) -> Result<u32, u32> {
        self.tree.setsid(caller).map_err(tree_errno)
    }
    pub(super) fn setpgid(&mut self, caller: u32, pid: i32, pgid: i32) -> Result<(), u32> {
        self.tree.setpgid(caller, pid, pgid).map_err(tree_errno)
    }
    pub(super) fn getpgid(&self, caller: u32, pid: i32) -> Result<u32, u32> {
        self.tree.getpgid(caller, pid).map_err(tree_errno)
    }
    pub(super) fn getsid(&self, caller: u32, pid: i32) -> Result<u32, u32> {
        self.tree.getsid(caller, pid).map_err(tree_errno)
    }
    #[cfg(feature = "ktest")]
    pub(super) fn is_busy(&self, tid: u32) -> bool {
        self.tree.is_busy(tid)
    }
    pub(super) fn wait4_request(&self, caller: u32, pid: i32, options: u32) -> Result<lumen_proc::WaitRequest, u32> {
        self.tree.wait4_request(caller, pid, options).map_err(tree_errno)
    }
    pub(super) fn waitid_request(
        &self,
        caller: u32,
        idtype: i32,
        id: i32,
        options: u32,
    ) -> Result<lumen_proc::WaitRequest, u32> {
        self.tree.waitid_request(caller, idtype, id, options).map_err(tree_errno)
    }
    pub(super) fn wait(&mut self, parent: &Process, request: lumen_proc::WaitRequest) -> Result<WaitResult, u32> {
        let ready = self.tree.wait(request).map_err(tree_errno)?;
        let ticks = match &ready {
            lumen_proc::WaitReady::Reported(report) => {
                let own = self.process_time(report.pid());
                let children = self.procs.get(&report.pid()).expect("reported process").children_time();
                core::array::from_fn(|i| own[i].saturating_add(children[i]))
            }
            _ => [0; 2],
        };
        let uid = match &ready {
            lumen_proc::WaitReady::Reported(report) => {
                self.procs.get(&report.pid()).expect("reported child").creds().uids().real
            }
            _ => 0,
        };
        let gone = match &ready {
            lumen_proc::WaitReady::Reported(lumen_proc::Report::Reaped { pid, .. }) => {
                let gone = self.procs.remove(pid).expect("reaped process in PROCS");
                gone.charge_tasks(-1);
                for (counter, ticks) in parent.children_ticks.iter().zip(ticks) {
                    counter.fetch_add(ticks, Ordering::Relaxed);
                }
                parent.child_changed();
                Some(gone)
            }
            _ => None,
        };
        Ok(WaitResult { ready, gone, ticks, uid })
    }

    /// Link `init` as pid 1 (`ProcTree::spawn_init`), setting its pid, or
    /// the tree's refusal (nothing changed).
    pub(super) fn link_init(&mut self, init: &Arc<Process>) -> Result<(), lumen_proc::SpawnInitError> {
        self.tree.spawn_init(RusageSlot::new(init.usage_slot))?;
        init.set_pid(INIT_PID);
        self.insert_process(INIT_PID, init);
        Ok(())
    }

    /// Link `thread` and its process as a new root (`spawn_root`, no
    /// parent): the pid, which is the leader's tid too, or `None` (nothing
    /// changed) when no pid is free.
    pub(super) fn link_root(&mut self, thread: &Arc<UserThread>) -> Option<u32> {
        let process = thread.process();
        let mut signal = process.signal.lock();
        let signals = signal.prepare_thread(thread, ThreadInit::ROOT).ok()?;
        let pid = match self.tree.spawn_root(RusageSlot::new(process.usage_slot)) {
            Ok(pid) => pid,
            Err(_) => {
                signal.cancel_thread(signals);
                return None;
            }
        };
        process.set_pid(pid);
        self.insert_thread(pid, thread, signals, &mut signal);
        self.insert_process(pid, process);
        Some(pid)
    }

    /// Return the child's pid, holding the parent's signal throughout; refuse
    /// with EINTR (exiting/fatal), ERESTARTNOINTR (pending signal), EAGAIN
    /// (RLIMIT_NPROC exceeded or no pid free), or the tree's errno.
    pub(super) fn link_child(
        &mut self,
        parent: &UserThread,
        thread: &Arc<UserThread>,
        request: ProcessClone,
    ) -> Result<u32, u32> {
        let signal = parent.process().signal.lock();
        self.check_nproc(parent.process(), &signal)?;
        let child = thread.process();
        // PROCS is held and the child is unreachable until insert_process:
        // no other thread can take its signal lock while we hold the parent's.
        child.inherit_signals(&signal);
        let init = signal.thread_init(parent.tid(), request);
        let mut child_signal = child.signal.lock();
        let signals = child_signal.prepare_thread(thread, init)?;
        let pid = match self.tree.fork_by(parent.process().pid(), parent.tid(), RusageSlot::new(child.usage_slot)) {
            Ok(pid) => pid,
            Err(e) => {
                child_signal.cancel_thread(signals);
                return Err(tree_errno(e));
            }
        };
        child.set_pid(pid);
        self.insert_thread(pid, thread, signals, &mut child_signal);
        self.insert_process(pid, child);
        Ok(pid)
    }

    /// Link `thread`, a non-leader thread of its (linked) process, with a
    /// tid from the tree (`ProcTree::add_thread`): the tid, or EAGAIN
    /// (RLIMIT_NPROC exceeded or no tid free) / the tree's refusal (nothing
    /// changed).
    pub(super) fn link_thread(
        &mut self,
        thread: &Arc<UserThread>,
        signals: ThreadSignals,
        signal: &mut SignalState,
    ) -> Result<u32, u32> {
        let pid = thread.process().pid();
        let tid = match self
            .check_nproc(thread.process(), signal)
            .and_then(|()| self.tree.add_thread(pid).map_err(tree_errno))
        {
            Ok(tid) => tid,
            Err(e) => {
                signal.cancel_thread(signals);
                return Err(e);
            }
        };
        self.insert_thread(tid, thread, signals, signal);
        Ok(tid)
    }

    #[cfg(feature = "ktest")]
    pub(super) fn link_ktest_thread(&mut self, thread: &Arc<UserThread>) -> Result<u32, u32> {
        let mut state = thread.process().signal.lock();
        let signals = state.prepare_thread(thread, ThreadInit::ROOT)?;
        let tid = match self.tree.add_thread(thread.process().pid()) {
            Ok(tid) => tid,
            Err(e) => {
                state.cancel_thread(signals);
                return Err(tree_errno(e));
            }
        };
        self.insert_thread(tid, thread, signals, &mut state);
        Ok(tid)
    }

    /// Re-key the sole survivor without changing its queue slot or identity.
    pub(super) fn take_leader_tid(&mut self, thread: &Arc<UserThread>, signal: &mut SignalState) {
        let (old, pid) = (thread.tid(), thread.process().pid());
        assert_eq!(thread.process().live_threads.load(Ordering::SeqCst), 1);
        if old != pid {
            assert!(!self.threads.contains_key(&pid));
            let entry = self.threads.remove(&old).expect("exec caller linked");
            assert!(Arc::ptr_eq(&entry, thread));
            signal.exchange_tid(old, pid);
            thread.exchange_tid(old, pid);
            self.threads.insert(pid, entry);
            self.tree.remove_thread(pid, old).expect("exec caller's old tid");
            thread.process().charge_tasks(-1);
            self.tree.rekey_creator(pid, old, Some(pid)).expect("exec caller's children re-keyed");
            *thread.process().exited_leader_nice.lock() = None;
            *thread.process().exited_leader_comm.lock() = None;
            thread.process().set_exited_leader_pdeath(None);
        }
        *thread.process().leader_exit.lock() = None;
        // A completed stop can still be recorded in the tree after siglock's
        // cancellation. Exec resumes the image without generating SIGCONT.
        let _ = self.tree.cont(pid).expect("exec process in tree");
    }

    /// Put `process` in `procs` as `pid`: panics if the pid is taken.
    pub(super) fn insert_process(&mut self, pid: u32, process: &Arc<Process>) {
        let displaced = self.procs.insert(pid, Arc::clone(process));
        assert!(displaced.is_none(), "pid {pid} handed out while in PROCS");
    }

    /// Give `thread` tid `tid` and put it in `threads` and in its process's
    /// signal state (`Process::signal` under `PROCS`, section 9's order).
    pub(super) fn insert_thread(
        &mut self,
        tid: u32,
        thread: &Arc<UserThread>,
        signals: ThreadSignals,
        signal: &mut SignalState,
    ) {
        thread.set_tid(tid);
        signal.insert_thread(tid, signals);
        let displaced = self.threads.insert(tid, Arc::clone(thread));
        assert!(displaced.is_none(), "tid {tid} handed out while in PROCS");
        thread.process().live_threads.fetch_add(1, Ordering::SeqCst);
        thread.process().charge_tasks(1);
    }

    /// Unlink `thread`: out of `threads`, its process's signal state and,
    /// for a non-leader, the tree. Returns `PROCS`' reference, for the
    /// caller to drop with `PROCS` released. Panics if it isn't linked.
    pub(super) fn unlink_thread(&mut self, thread: &Arc<UserThread>) -> Arc<UserThread> {
        let (pid, tid) = (thread.process().pid(), thread.tid());
        if tid != pid
            && let Err(e) = self.tree.remove_thread(pid, tid)
        {
            panic!("thread {tid} of {pid} unlinked: {e}");
        }
        if tid != pid {
            thread.process().charge_tasks(-1);
        }
        // Linux retains a leader until reap, even after its thread has exited.
        if tid == pid {
            thread.process().set_exited_leader_pdeath(thread.pdeath_signal());
        }
        if let Some(kernel) = thread.scheduler_thread() {
            if tid == pid {
                *thread.process().exited_leader_nice.lock() = Some(kernel.nice());
                *thread.process().exited_leader_comm.lock() = Some(kernel.comm());
            }
            for (counter, ticks) in thread.process().dead_ticks.iter().zip(kernel.cpu_time()) {
                counter.fetch_add(ticks, Ordering::Relaxed);
            }
        } else if tid == pid {
            thread.process().exited_leader_comm.lock().get_or_insert([0; 16]);
        }
        let completed = {
            let mut state = thread.process().signal.lock();
            let completed = state.participate_stop(tid);
            state.remove_thread(tid);
            let before = thread.process().live_threads.fetch_sub(1, Ordering::SeqCst);
            assert!(before > 0);
            if before == 2 && state.exec_waiter.is_some() {
                thread.process().exec_wait.wake_all();
            }
            completed
        };
        if let Some(stop) = completed {
            self.complete_stop(thread.process(), stop);
        }
        let gone = self.threads.remove(&tid).unwrap_or_else(|| panic!("thread {tid} wasn't in PROCS"));
        assert!(Arc::ptr_eq(&gone, thread), "tid {tid} in PROCS is another thread");
        gone
    }

    /// Whether `pid` has no thread left in `threads` or the tree.
    pub(super) fn no_thread_left(&self, pid: u32) -> bool {
        self.tree.threads(pid).is_empty() && !self.threads.contains_key(&pid)
    }

    /// Oldest thread of `pid` that has not begun exit (`find_alive_thread`):
    /// the leader if live, else the first live non-leader in `tids` order.
    fn find_alive_thread(&self, pid: u32) -> Option<u32> {
        if self.threads.get(&pid).is_some_and(|t| !t.is_exiting()) {
            return Some(pid);
        }
        self.tree.threads(pid).iter().copied().find(|&tid| self.threads.get(&tid).is_some_and(|t| !t.is_exiting()))
    }

    /// `PR_SET_PDEATHSIG` for slot `i` of `child_pid`: slot `0` is the leader
    /// (live thread or `exited_leader_pdeath`), slots `1..` are its non-leader
    /// threads in `tree.threads(child_pid)` order. `None` past the last thread.
    fn pdeath_at(&self, child: &Process, child_pid: u32, i: usize) -> Option<Option<Signal>> {
        if i == 0 {
            Some(self.threads.get(&child_pid).map_or_else(|| child.exited_leader_pdeath(), |t| t.pdeath_signal()))
        } else {
            let &tid = self.tree.threads(child_pid).get(i - 1)?;
            Some(self.threads.get(&tid).and_then(|t| t.pdeath_signal()))
        }
    }

    /// Deliver `PR_SET_PDEATHSIG` for every thread of `child_pid` that set one
    /// (including an exited leader whose siblings still live, matching Linux's
    /// `for_each_thread`), as `SEND_SIG_NOINFO` (`SI_USER`,
    /// `si_pid = sender_tgid`, `si_uid = sender real uid`) to `child_pid`'s whole thread
    /// group. Returns early without sending when `child_pid` is already a
    /// zombie. Caller holds `PROCS` with no `Process::signal` lock held.
    fn send_pdeathsig(&mut self, child_pid: u32, sender: &Process) {
        if matches!(self.tree.state(child_pid), Some(ProcState::Zombie(_))) {
            return;
        }
        let Some(child) = self.procs.get(&child_pid).cloned() else { return };
        let mut i = 0;
        while let Some(sig) = self.pdeath_at(&child, child_pid, i) {
            i += 1;
            if let Some(sig) = sig {
                // Linux's `forget_original_parent` likewise ignores delivery errors.
                let info = user_noinfo_siginfo(sig, sender.pid(), sender.creds().uids().real);
                if self.signal_permission_as(sender, &child, Some(info)).is_ok() {
                    let _ = self.send_to(&child, None, info, SenderClass::SiUser);
                }
            }
        }
    }

    /// Exit step 2 for a non-last thread: re-key its children to the oldest
    /// live sibling and deliver their `PR_SET_PDEATHSIG`. When every remaining
    /// thread has already begun exit (`find_alive_thread` returns `None`),
    /// clear the stale creator tid to `None` without signalling so step 4's
    /// `exit_in_tree` reparents those children to pid 1 and delivers their
    /// `PR_SET_PDEATHSIG` once.
    pub(super) fn reparent_thread_exit(&mut self, pid: u32, exiting_tid: u32) {
        let sender = self.procs.get(&pid).expect("exiting process").clone();
        if let Some(next) = self.find_alive_thread(pid) {
            let mut cursor = RekeyCursor::START;
            while let Some((child_pid, next_cursor)) =
                self.tree.rekey_creator_next(pid, exiting_tid, Some(next), cursor).expect("live parent rekey")
            {
                cursor = next_cursor;
                self.send_pdeathsig(child_pid, &sender);
            }
        } else {
            self.tree.rekey_creator(pid, exiting_tid, None).expect("live parent clear creator");
        }
    }

    /// `pid`, in `procs` with no thread left (asserted), ends with `status`
    /// in the tree, its children going to pid 1. Notify publishes child_changed;
    /// each live child newly adopted by pid 1 receives its `PR_SET_PDEATHSIG`
    /// (zero extra allocation: scanned directly from `INIT_PID`'s appended
    /// children suffix). Note a deliberate ordering departure from Linux's
    /// `exit_notify`: `PR_SET_PDEATHSIG` is sent after orphaned-pgrp
    /// `SIGHUP`/`SIGCONT` rather than during `forget_original_parent` before
    /// them, because `ProcTree::exit` updates the tree and yields all exit
    /// actions as one unit.
    ///
    /// The return value holds the processes that left `PROCS` (a root, a child
    /// of an autoreaping parent, and their released zombies), for the
    /// caller to drop with `PROCS` released. A process whose zombie waits
    /// for its parent's wait stays. `NoMem` (nothing changed) if the
    /// heap refuses the tree's reservations or room for that list.
    pub(super) fn exit_in_tree(&mut self, pid: u32, status: ExitStatus) -> Result<Vec<Arc<Process>>, ExitError> {
        let sender = self.procs.get(&pid).expect("exiting process").clone();
        assert!(self.no_thread_left(pid), "pid {pid} exits with a thread still linked");
        // At most itself and each zombie child leave.
        let mut gone = Vec::new();
        gone.try_reserve(self.tree.children(pid).len() + 1).map_err(|_| ExitError::NoMem)?;
        let start = self.tree.children(INIT_PID).len();
        let was_init_child = self.tree.parent(pid) == Some(Some(INIT_PID));
        let Self { tree, procs, .. } = self;
        let autoreap = |parent: u32| procs.get(&parent).is_some_and(|p| p.autoreaps());
        let outcome = tree.exit(pid, status, Some(INIT_PID), autoreap)?;
        for action in outcome {
            match action {
                ExitAction::Released { child, .. } => {
                    let process = self.procs.remove(&child).expect("released process");
                    process.charge_tasks(-1);
                    gone.push(process);
                }
                ExitAction::Notify { parent, child, status, released } => {
                    Self::notify_child(
                        self.procs.get(&parent).expect("live parent"),
                        self.procs.get(&child).expect("notified child"),
                        status.into(),
                    );
                    if released.is_some() {
                        let process = self.procs.remove(&child).expect("released zombie");
                        process.charge_tasks(-1);
                        gone.push(process);
                    }
                }
                ExitAction::HangupThenContinue { pgid } => {
                    for signal in [Signal::HUP, Signal::CONT] {
                        let _ = self.send_process_privileged(
                            INIT_PID,
                            -(pgid as i32),
                            Ok(Some(SigInfo::new(signal, general::SI_KERNEL as i32))),
                            SenderClass::SiUser,
                        );
                    }
                }
            }
        }
        // If `pid` was a child of `INIT_PID` and was autoreaped by `tree.exit`,
        // removing `pid` from `INIT_PID.children[..start]` shifted the newly
        // adopted suffix left by one.
        let mut i = start - usize::from(was_init_child && !self.tree.contains(pid));
        while i < self.tree.children(INIT_PID).len() {
            let child_pid = self.tree.children(INIT_PID)[i];
            i += 1;
            self.send_pdeathsig(child_pid, &sender);
        }
        Ok(gone)
    }

    /// Check that the table agrees with itself and its tree, both ways
    /// (ktests): each thread's tid is its key and its process is `procs`'
    /// for its pid; each process's pid is its key, the threads mapping to
    /// it are exactly its live leader (but pid 1's: none) and the tree's
    /// threads of it, and its signal state holds exactly those tids;
    /// `procs` holds every process in the tree; and the tree's own
    /// invariants.
    #[cfg(feature = "ktest")]
    pub(super) fn check(&self) -> Result<(), &'static str> {
        for (&tid, thread) in &self.threads {
            if thread.tid() != tid {
                return Err("a thread's tid isn't its key");
            }
            let pid = thread.process().pid();
            if !self.procs.get(&pid).is_some_and(|p| Arc::ptr_eq(p, thread.process())) {
                return Err("a thread's process isn't PROCS' process for its pid");
            }
        }
        for (&pid, process) in &self.procs {
            if process.pid() != pid {
                return Err("a process's pid isn't its key");
            }
            let mut tids: Vec<u32> = self.tree.threads(pid).to_vec();
            if let Some(leader) = self.threads.get(&pid) {
                if !Arc::ptr_eq(leader.process(), process) {
                    return Err("a pid's leader thread is another process's");
                }
                tids.push(pid);
            }
            tids.sort_unstable();
            let mapped: Vec<u32> =
                self.threads.iter().filter(|(_, t)| Arc::ptr_eq(t.process(), process)).map(|(&tid, _)| tid).collect();
            if mapped != tids {
                return Err("a process's threads in PROCS aren't its leader and the tree's");
            }
            let signal = process.signal.lock();
            if !signal.tids().eq(tids.iter().copied()) || !tids.iter().all(|&t| signal.has_thread(t)) {
                return Err("a process's signal state isn't exactly its threads'");
            }
            if let Some(Some(pp)) = self.tree.parent(pid)
                && pp != INIT_PID
                && self.find_alive_thread(pp).is_some()
            {
                let Some(Some(creator)) = self.tree.creator(pid) else {
                    return Err("a child of a live user parent has no creator tid");
                };
                if !self.threads.get(&creator).is_some_and(|t| t.process().pid() == pp) {
                    return Err("a child's creator tid isn't a linked thread of its parent");
                }
            }
        }
        if self.procs.keys().any(|&pid| !self.tree.contains(pid)) || self.tree.len() != self.procs.len() {
            return Err("PROCS and the tree hold different processes");
        }
        self.tree.check_invariants();
        Ok(())
    }
    pub(super) fn ps_rows(&self) -> Vec<PsRow> {
        let t = self;
        let mut rows: BTreeMap<u32, PsRow> = BTreeMap::new();
        for &pid in t.procs.keys() {
            let ppid = t.tree.parent(pid).expect("a process in PROCS is in the tree").unwrap_or(0);
            let state = t.tree.state(pid).expect("a process in PROCS is in the tree");
            rows.insert(pid, PsRow { pid, ppid, threads: Vec::new(), state });
        }
        for (&tid, thread) in &t.threads {
            let pid = thread.process().pid();
            let row = rows.get_mut(&pid).expect("a thread's process is in PROCS");
            let entry = (tid, thread.kernel_thread.load(Ordering::Acquire));
            if tid == pid { row.threads.insert(0, entry) } else { row.threads.push(entry) }
        }
        rows.into_values().collect()
    }
    /// Linux `kill_ok_by_cred` and the session-local SIGCONT exception.
    fn signal_permission(&self, target: &Process, info: Option<SigInfo>) -> Result<(), u32> {
        let Some(thread) = try_current_thread() else {
            debug_assert!(crate::sched::current_address_space().is_none(), "user mm without Linux thread");
            return Ok(());
        };
        self.signal_permission_as(thread.process(), target, info)
    }

    fn signal_permission_as(&self, caller: &Process, target: &Process, info: Option<SigInfo>) -> Result<(), u32> {
        let cont = info.is_some_and(|i| i.signal() == Signal::CONT)
            && self.tree.getsid(caller.pid(), 0).ok() == self.tree.getsid(caller.pid(), target.pid() as i32).ok();
        if caller.creds().may_signal(&target.creds(), caller.pid() == target.pid(), cont) {
            Ok(())
        } else {
            Err(errno::EPERM)
        }
    }

    pub(super) fn send_thread(
        &mut self,
        tgid: Option<u32>,
        tid: u32,
        info: Result<Option<SigInfo>, u32>,
        sender: SenderClass,
    ) -> Result<(), u32> {
        let t = self.threads.get(&tid).cloned().ok_or(errno::ESRCH)?;
        if tgid.is_some_and(|pid| pid != t.process().pid()) {
            return Err(errno::ESRCH);
        }
        let info = info?;
        self.signal_permission(t.process(), info)?;
        if let Some(info) = info {
            self.send_to(t.process(), Some(tid), info, sender)?;
        }
        Ok(())
    }
    pub(super) fn send_process(
        &mut self,
        caller: u32,
        pid: i32,
        info: Result<Option<SigInfo>, u32>,
        sender: SenderClass,
    ) -> Result<(), u32> {
        self.send_process_as(caller, pid, info, sender, false)
    }

    /// Trusted kernel delivery, equivalent to Linux's SEND_SIG_PRIV.
    pub(super) fn send_process_privileged(
        &mut self,
        caller: u32,
        pid: i32,
        info: Result<Option<SigInfo>, u32>,
        sender: SenderClass,
    ) -> Result<(), u32> {
        self.send_process_as(caller, pid, info, sender, true)
    }

    fn send_process_as(
        &mut self,
        caller: u32,
        pid: i32,
        info: Result<Option<SigInfo>, u32>,
        sender: SenderClass,
        privileged: bool,
    ) -> Result<(), u32> {
        if pid > 0 {
            let process = self.procs.get(&(pid as u32)).cloned().ok_or(errno::ESRCH)?;
            let info = info?;
            if !privileged {
                self.signal_permission(&process, info)?;
            }
            if let Some(info) = info {
                self.send_to(&process, None, info, sender)?;
            }
            return Ok(());
        }
        let targets: Vec<_> = if pid == -1 {
            self.procs.iter().filter(|&(&id, _)| id != INIT_PID && id != caller).map(|(_, p)| Arc::clone(p)).collect()
        } else {
            let pgid = if pid == 0 { self.tree.pgid(caller).expect("live caller") } else { pid.unsigned_abs() };
            self.tree
                .pgrp_members(pgid)
                .map(|id| Arc::clone(self.procs.get(&id).expect("pgrp member in PROCS")))
                .collect()
        };
        if targets.is_empty() {
            return Err(errno::ESRCH);
        }
        let info = info?;
        let mut allowed = false;
        for process in targets {
            if privileged || self.signal_permission(&process, info).is_ok() {
                allowed = true;
                if let Some(info) = info {
                    self.send_to(&process, None, info, sender)?;
                }
            }
        }
        if allowed || pid == -1 { Ok(()) } else { Err(errno::EPERM) }
    }

    /// Whether session `sid` has any live (non-zombie) member process.
    pub(super) fn session_has_live_members(&self, sid: u32) -> bool {
        self.procs.keys().any(|&pid| {
            pid != INIT_PID
                && self.tree.sid(pid) == Some(sid)
                && !matches!(self.tree.state(pid), Some(ProcState::Zombie(_)))
        })
    }

    /// Send `signal` to every live (non-zombie) process whose real, effective,
    /// saved or filesystem UID equals `uid` under one `PROCS` hold.
    /// Returns the number of live processes signaled.
    pub(super) fn signal_uid(&mut self, uid: u32, signal: Signal) -> usize {
        let info = SigInfo::new(signal, general::SI_KERNEL as i32);
        let mut count = 0;
        let mut notified: Vec<(u32, lumen_proc::StateChange, lumen_proc::WaitStatus)> = Vec::new();
        for (&pid, process) in &self.procs {
            if pid == INIT_PID || matches!(self.tree.state(pid), Some(ProcState::Zombie(_))) {
                continue;
            }
            if !process.has_uid(uid) {
                continue;
            }
            count += 1;
            let mut state = process.signal.lock();
            let (_result, change) =
                Self::send_locked(&mut self.tree, process, &mut state, None, info, SenderClass::SiUser, None);
            drop(state);
            if let Some((change, status)) = change {
                notified.push((pid, change, status));
            }
        }
        for (pid, change, status) in notified {
            self.notify_change(pid, change, status);
        }
        count
    }

    /// Send `signal` to every live (non-zombie) process in session `sid` under
    /// one `PROCS` hold, so a pid reused after a snapshot can never be hit.
    /// Returns the number of live members signaled.
    pub(super) fn signal_session(&mut self, sid: u32, signal: Signal) -> usize {
        let info = SigInfo::new(signal, general::SI_KERNEL as i32);
        let mut count = 0;
        let mut notified: Vec<(u32, lumen_proc::StateChange, lumen_proc::WaitStatus)> = Vec::new();
        for (&pid, process) in &self.procs {
            if pid == INIT_PID || self.tree.sid(pid) != Some(sid) {
                continue;
            }
            if matches!(self.tree.state(pid), Some(ProcState::Zombie(_))) {
                continue;
            }
            count += 1;
            let mut state = process.signal.lock();
            let (_result, change) =
                Self::send_locked(&mut self.tree, process, &mut state, None, info, SenderClass::SiUser, None);
            drop(state);
            if let Some((change, status)) = change {
                notified.push((pid, change, status));
            }
        }
        for (pid, change, status) in notified {
            self.notify_change(pid, change, status);
        }
        count
    }

    /// Send one thread-directed SI_KERNEL SIGKILL to the first live thread
    /// of this group. Exiting groups receive no duplicate signal or WARN.
    fn oom_kill_group(tree: &mut ProcTree, process: &Process, tid: Option<u32>) -> bool {
        let Some(tid) = tid else { return false };
        let mut state = process.signal.lock();
        if state.oom_exiting() {
            return false;
        }
        let (result, change) = Self::send_locked(
            tree,
            process,
            &mut state,
            Some(tid),
            SigInfo::new(Signal::KILL, general::SI_KERNEL as i32),
            SenderClass::Other,
            None,
        );
        result.expect("live tid and fixed standard SIGKILL slot");
        debug_assert!(change.is_none(), "SIGKILL has no continue notification");
        true
    }

    pub(super) fn oom_candidate(
        &self,
        process: &Process,
        scope: &crate::mm::oom::Scope,
    ) -> Option<(lumen_proc::oom::Candidate, bool)> {
        let pid = process.pid();
        let zombie = matches!(self.tree.state(pid), Some(ProcState::Zombie(_)));
        let (pointer, rss, tables, retiring) = {
            let mm = process.mm.lock();
            let space = mm.as_ref()?;
            if !scope.covers(space) {
                return None;
            }
            (Arc::as_ptr(space), space.rss_pages(), space.table_pages(), space.oom.is_victim())
        };
        // Never nest two Process::mm leaves or take vfork_done under mm.
        let vfork = process.vfork_done.lock().is_some();
        let vfork_sharing = vfork
            && self
                .tree
                .parent(pid)
                .flatten()
                .and_then(|p| self.procs.get(&p).filter(|_| !matches!(self.tree.state(p), Some(ProcState::Zombie(_)))))
                .is_some_and(|parent| parent.mm.lock().as_ref().is_some_and(|mm| Arc::as_ptr(mm) == pointer));
        Some((
            lumen_proc::oom::Candidate {
                pid,
                order: process.usage_slot,
                rss,
                tables,
                init: pid == INIT_PID,
                zombie,
                vfork_sharing,
            },
            retiring,
        ))
    }

    /// No allocation and no Lock 1: read counters, mark one space, and kill
    /// all its non-exiting sharers before releasing PROCS.
    pub(super) fn oom_decide(
        &mut self,
        began: u64,
        last_chance: &mut bool,
        scope: &crate::mm::oom::Scope,
    ) -> crate::mm::oom::Decision {
        use crate::mm::oom::{self, Decision, KillReport};
        let selection = match oom::before_selection(began, last_chance, scope) {
            Ok(selection) => selection,
            Err(decision) => return decision,
        };
        // Linux oom_evaluate_task waits while any eligible member is exiting
        // as a victim, irrespective of which scope selected it.
        if self.procs.values().any(|p| self.oom_candidate(p, scope).is_some_and(|(_, retiring)| retiring)) {
            return selection.wait();
        }
        let choose = || {
            lumen_proc::oom::choose_victim(
                self.procs.values().filter_map(|p| self.oom_candidate(p, scope).map(|(c, _)| c)),
            )
        };
        #[cfg(feature = "ktest")]
        let winner =
            if matches!(scope, oom::Scope::Global) { oom::test_choice().unwrap_or_else(choose) } else { choose() };
        #[cfg(not(feature = "ktest"))]
        let winner = choose();
        let Some(pid) = winner else {
            return Decision::Fallback;
        };
        let Some(process) = self.procs.get(&pid) else {
            debug_assert!(false, "OOM winner {pid} not in PROCS");
            return Decision::Retry;
        };
        let (marked, space, rss_pages) = {
            let mm = process.mm.lock();
            let Some(space) = mm.as_ref() else { return Decision::Retry };
            let marked = match selection.mark(space) {
                Ok(marked) => marked,
                Err(decision) => return decision,
            };
            (marked, Arc::clone(space), space.rss_pages())
        };
        let mut killed = false;
        let mut sharers_killed = 0;
        for (&other_pid, other) in &self.procs {
            // Keep the marked allocation pinned even if its process detaches
            // mm during teardown; a reused address must never match a sharer.
            let shares = other_pid != INIT_PID && other.mm.lock().as_ref().is_some_and(|mm| Arc::ptr_eq(mm, &space));
            if shares {
                let tid = self.find_alive_thread(other_pid);
                if Self::oom_kill_group(&mut self.tree, other, tid) {
                    if other_pid == pid {
                        killed = true;
                    } else {
                        sharers_killed += 1;
                    }
                }
            }
        }
        let held = self.threads.get(&pid).and_then(|t| t.scheduler_thread());
        let comm = sched::TaskName::from_comm(&process.leader_comm(held.as_deref())).display();
        marked.victim(KillReport { pid, rss_pages, comm, killed, sharers_killed, space, held })
    }

    /// The table hold pins identities through continue and parent notification.
    fn send_to(&mut self, process: &Process, tid: Option<u32>, info: SigInfo, sender: SenderClass) -> Result<(), u32> {
        // The kernel's reaper has no user thread and cannot be killed or stopped.
        if process.pid() == INIT_PID {
            return Ok(());
        }
        let info = super::signal::visible_siginfo(info, &process.creds());
        let mut state = process.signal.lock();
        let (result, change) = Self::send_locked(&mut self.tree, process, &mut state, tid, info, sender, None);
        drop(state);
        if let Some((change, status)) = change {
            self.notify_change(process.pid(), change, status);
        }
        result.map(|_| ())
    }

    fn send_locked(
        tree: &mut ProcTree,
        process: &Process,
        state: &mut SignalState,
        tid: Option<u32>,
        info: SigInfo,
        sender: SenderClass,
        timer_instance: Option<u64>,
    ) -> (SendResult, SendChange) {
        let change = if info.signal() == Signal::CONT && !state.ending() {
            let cancelled = state.cancel_stop(process);
            if let Some((signal, _)) = cancelled {
                // The signal state may have completed (or begun) the stop
                // before its tree publication. Materialize it only inside
                // this PROCS hold, then replace it with the continued status.
                // Waiters cannot see that intermediate tree state; only the
                // CONT notification selected below is sent.
                let _ = tree.stop(process.pid(), signal).expect("live continuing process");
            }
            tree.cont(process.pid())
                .ok()
                .map(|change| (change, cancelled.map_or(lumen_proc::WaitStatus::Continued, |(_, status)| status)))
        } else {
            None
        };
        let result = state.send_result(tid, info, sender, timer_instance);
        if state.ending() {
            let _ = state.cancel_stop(process);
        }
        (result, change)
    }

    /// A captured expiry checks its instance, sends and rearms in one siglock hold.
    pub(super) fn expire_timer(&mut self, process: &Arc<Process>, id: timer::TimerId, instance: u64, now: u64) {
        let mut state = process.signal.lock();
        let Some(info) = timer::prepare(&mut state, id, instance, now) else { return };
        let target = match &state.timers.get(id).expect("live timer").notify {
            timer::TimerNotify::Process => Some(None),
            timer::TimerNotify::None => None,
            timer::TimerNotify::Thread(target) => self
                .threads
                .iter()
                .find(|(_, t)| core::ptr::eq(Arc::as_ptr(t), target.as_ptr()))
                .map(|(&tid, _)| Some(tid)),
        };
        let (result, change) = match (info, target) {
            (Some(info), Some(tid)) => Self::send_locked(
                &mut self.tree,
                process,
                &mut state,
                tid,
                info,
                SenderClass::Other,
                matches!(id, timer::TimerId::Posix(_)).then_some(instance),
            ),
            _ => (Ok(None), None),
        };
        timer::finish(process, &mut state, id, now, result);
        drop(state);
        if let Some((change, status)) = change {
            self.notify_change(process.pid(), change, status);
        }
    }

    /// Deliver any expired CPU-time interval timer signals (`SIGVTALRM`,
    /// `SIGPROF`) through `send_locked` under `PROCS` then `signal`.
    pub(super) fn deliver_cpu_timers(&mut self, process: &Process) {
        let mut state = process.signal.lock();
        for (kind, sig) in [(timer::CpuItimerKind::Virtual, Signal::VTALRM), (timer::CpuItimerKind::Prof, Signal::PROF)]
        {
            if !timer::take_pending_cpu_timer(process, &mut state, kind) || process.pid() == INIT_PID {
                continue;
            }
            let (result, change) = Self::send_locked(
                &mut self.tree,
                process,
                &mut state,
                None,
                SigInfo::new(sig, general::SI_KERNEL as i32),
                SenderClass::Other,
                None,
            );
            result.expect("standard signal");
            debug_assert!(change.is_none());
        }
    }

    pub(super) fn orphaned(&self, process: &Process) -> bool {
        let group = self.tree.pgid(process.pid()).expect("live stop group");
        self.tree.is_orphaned_pgrp(group)
    }

    #[cfg(feature = "ktest")]
    pub(super) fn child_group_for_ktest(&mut self, parent: u32, child: u32) {
        self.tree.setpgid(parent, child as i32, child as i32).expect("child in the parent's session");
    }

    pub(super) fn complete_stop(&mut self, process: &Process, stop: super::signal::GroupStop) {
        let state = process.signal.lock();
        if state.ending() {
            return;
        }
        let Some(signal) = state.completed_stop_signal(stop) else { return };
        let change = self.tree.stop(process.pid(), signal).expect("live stopped process");
        drop(state);
        self.notify_change(process.pid(), change, lumen_proc::WaitStatus::Stopped(signal));
    }

    fn notify_change(&self, child: u32, change: lumen_proc::StateChange, status: lumen_proc::WaitStatus) {
        if let lumen_proc::StateChange::Changed { parent: Some(parent) } = change {
            Self::notify_child(
                self.procs.get(&parent).expect("live parent"),
                self.procs.get(&child).expect("notified child"),
                status,
            );
        }
    }

    fn notify_child(parent: &Process, child: &Process, status: lumen_proc::WaitStatus) {
        parent.child_changed();
        let mut state = parent.signal.lock();
        let action = state.action(Signal::CHLD);
        if action.handler == SIG_IGN
            || (matches!(status, lumen_proc::WaitStatus::Stopped(_) | lumen_proc::WaitStatus::Continued)
                && action.flags & u64::from(general::SA_NOCLDSTOP) != 0)
        {
            return;
        }
        let status = status.siginfo();
        let mut bytes = [0; 128];
        bytes[8..12].copy_from_slice(&status.code.to_ne_bytes());
        bytes[16..20].copy_from_slice(&child.pid().to_ne_bytes());
        bytes[20..24].copy_from_slice(&parent.creds().visible_id(child.creds().uids().real).to_ne_bytes());
        bytes[24..28].copy_from_slice(&status.status.to_ne_bytes());
        state
            .send_process_privileged(SigInfo::from_user(Signal::CHLD, bytes), SenderClass::SiUser)
            .expect("standard SIGCHLD");
    }
}

crate::ktest!(
    fn reaped_usage_includes_descendants_once() {
        use crate::{kassert, kassert_eq};
        fn process() -> Arc<Process> {
            Arc::new(Process::new(
                None,
                None,
                None,
                SignalState::new(),
                ConsoleState::new(ConsoleIo::Capture, Vec::new()),
                false,
                None,
            ))
        }
        let mut table = ProcTable::new(PID_MAX);
        let init = process();
        table.link_init(&init).map_err(|_| "init")?;
        let parent = Arc::new(UserThread::unbound_for_ktest(process()));
        table.link_root(&parent).ok_or("parent")?;
        let child = Arc::new(UserThread::unbound_for_ktest(process()));
        let pid = table.link_child(&parent, &child, ProcessClone::FORK).map_err(|_| "child")?;
        kassert_eq!(table.live_process_count(), 3);
        for (counter, value) in child.process().dead_ticks.iter().zip([7, 11]) {
            counter.store(value, Ordering::Relaxed);
        }
        for (counter, value) in child.process().children_ticks.iter().zip([13, 17]) {
            counter.store(value, Ordering::Relaxed);
        }
        kassert_eq!(table.process_time(pid), [7, 11]);
        drop(table.unlink_thread(&child));
        drop(table.exit_in_tree(pid, ExitStatus::Exited(0)).map_err(|_| "exit")?);
        kassert_eq!(table.live_process_count(), 2);
        let peek = table
            .waitid_request(parent.process().pid(), 1, pid as i32, general::WEXITED | general::WNOWAIT)
            .map_err(|_| "peek request")?;
        for _ in 0..2 {
            let result = table.wait(parent.process(), peek).map_err(|_| "peek")?;
            kassert_eq!(result.ticks, [20, 28]);
            kassert!(result.gone.is_none());
            kassert_eq!(parent.process().children_time(), [0, 0]);
        }
        let reap = table.wait4_request(parent.process().pid(), pid as i32, 0).map_err(|_| "wait4 request")?;
        let result = table.wait(parent.process(), reap).map_err(|_| "reap")?;
        kassert_eq!(result.ticks, [20, 28]);
        kassert!(result.gone.is_some());
        kassert_eq!(parent.process().children_time(), [20, 28]);
        kassert_eq!(table.process_time(parent.process().pid()), [0, 0]);
        kassert!(matches!(table.wait(parent.process(), reap), Err(errno::ECHILD)));
        kassert_eq!(parent.process().children_time(), [20, 28]);
        Ok(())
    }
);

crate::ktest!(
    fn non_leader_exec_rekeys_forked_child_creator() {
        use crate::kassert_eq;
        fn process() -> Arc<Process> {
            Arc::new(Process::new(
                None,
                None,
                None,
                SignalState::new(),
                ConsoleState::new(ConsoleIo::Capture, Vec::new()),
                false,
                None,
            ))
        }
        let mut table = ProcTable::new(PID_MAX);
        let init = process();
        table.link_init(&init).map_err(|_| "init")?;
        let parent_proc = process();
        let leader = Arc::new(UserThread::unbound_for_ktest(Arc::clone(&parent_proc)));
        let parent_pid = table.link_root(&leader).ok_or("parent")?;
        let sibling = Arc::new(UserThread::unbound_for_ktest(Arc::clone(&parent_proc)));
        let sibling_tid = table.link_ktest_thread(&sibling).map_err(|_| "sibling")?;
        let child = Arc::new(UserThread::unbound_for_ktest(process()));
        let child_pid = table.link_child(&sibling, &child, ProcessClone::FORK).map_err(|_| "child")?;
        kassert_eq!(table.tree.creator(child_pid), Some(Some(sibling_tid)));
        table.check()?;

        // Leader leaves as in `de_thread`; sibling becomes sole survivor and takes leader tid.
        drop(table.unlink_thread(&leader));
        table.reparent_thread_exit(parent_pid, parent_pid);
        {
            let mut state = parent_proc.signal.lock();
            table.take_leader_tid(&sibling, &mut state);
        }
        kassert_eq!(sibling.tid(), parent_pid);
        kassert_eq!(table.tree.creator(child_pid), Some(Some(parent_pid)));
        // Fails if `take_leader_tid` omits re-keying children from `old` to `pid`.
        table.check()?;
        Ok(())
    }
);

crate::ktest!(
    fn zombie_leader_pdeathsig_fires_when_parent_exits() {
        use crate::{kassert, kassert_eq};
        fn process_with_signal(signal: SignalState) -> Arc<Process> {
            Arc::new(Process::new(
                None,
                None,
                None,
                signal,
                ConsoleState::new(ConsoleIo::Capture, Vec::new()),
                false,
                None,
            ))
        }
        let mut init_sig = SignalState::new();
        init_sig
            .set_action(Signal::CHLD, KernelSigaction { handler: SIG_IGN, ..KernelSigaction::default() })
            .expect("init SIGCHLD ignore");
        let mut table = ProcTable::new(PID_MAX);
        let init = process_with_signal(init_sig);
        table.link_init(&init).map_err(|_| "init")?;

        // Create grandparent -> {bystander, parent -> child}, then exit
        // grandparent so both `bystander` (older) and `parent` become children
        // of INIT_PID. When `parent` exits and is autoreaped by INIT_PID,
        // `child` gets USR1 (proving the suffix shift doesn't skip it) while
        // `bystander` (armed with USR2) must NOT be signalled (proving the
        // suffix scan doesn't step back into older INIT_PID children).
        let gp = Arc::new(UserThread::unbound_for_ktest(process_with_signal(SignalState::new())));
        let gp_pid = table.link_root(&gp).ok_or("grandparent")?;
        let bystander_proc = process_with_signal(SignalState::new());
        let bystander = Arc::new(UserThread::unbound_for_ktest(Arc::clone(&bystander_proc)));
        let bystander_pid = table.link_child(&gp, &bystander, ProcessClone::FORK).map_err(|_| "bystander")?;
        let parent_proc = process_with_signal(SignalState::new());
        let parent = Arc::new(UserThread::unbound_for_ktest(Arc::clone(&parent_proc)));
        let parent_pid = table.link_child(&gp, &parent, ProcessClone::FORK).map_err(|_| "parent")?;
        drop(table.unlink_thread(&gp));
        drop(table.exit_in_tree(gp_pid, ExitStatus::Exited(0)).map_err(|_| "gp exit")?);
        kassert_eq!(table.tree.parent(bystander_pid), Some(Some(INIT_PID)));
        kassert_eq!(table.tree.parent(parent_pid), Some(Some(INIT_PID)));
        bystander.set_pdeath_signal(Some(Signal::USR2));

        let child_proc = process_with_signal(SignalState::new());
        let child_leader = Arc::new(UserThread::unbound_for_ktest(Arc::clone(&child_proc)));
        let child_pid = table.link_child(&parent, &child_leader, ProcessClone::FORK).map_err(|_| "child")?;
        let child_sibling = Arc::new(UserThread::unbound_for_ktest(Arc::clone(&child_proc)));
        let _child_tid = table.link_ktest_thread(&child_sibling).map_err(|_| "child sibling")?;

        // Only the child's leader sets PR_SET_PDEATHSIG, then exits while its sibling lives.
        child_leader.set_pdeath_signal(Some(Signal::USR1));
        drop(table.unlink_thread(&child_leader));
        table.reparent_thread_exit(child_pid, child_pid);
        table.check()?;

        // Parent exits and is autoreaped by INIT_PID; child is reparented and receives USR1,
        // while the older bystander child of INIT_PID does not receive USR2.
        drop(table.unlink_thread(&parent));
        let gone = table.exit_in_tree(parent_pid, ExitStatus::Exited(0)).map_err(|_| "parent exit")?;
        kassert_eq!(gone.len(), 1);
        kassert_eq!(table.tree.parent(child_pid), Some(Some(INIT_PID)));
        kassert!(child_proc.thread_pending_signals(child_sibling.tid()).contains(Signal::USR1));
        kassert!(!bystander_proc.thread_pending_signals(bystander.tid()).contains(Signal::USR2));
        table.check()?;
        Ok(())
    }
);

impl Drop for ProcTable {
    fn drop(&mut self) {
        for process in self.procs.values() {
            let count = process.charged_tasks.load(Ordering::Relaxed);
            process.charge_tasks(-(count as i64));
        }
    }
}

crate::ktest!(
    fn credentials_pdeath_checks_exiting_parent() {
        use crate::{kassert, kassert_eq};
        fn process() -> Arc<Process> {
            Arc::new(Process::new(
                None,
                None,
                None,
                SignalState::new(),
                ConsoleState::new(ConsoleIo::Capture, Vec::new()),
                false,
                None,
            ))
        }
        let mut table = ProcTable::new(PID_MAX);
        let init = process();
        table.link_init(&init).map_err(|_| "init")?;
        let parent = Arc::new(UserThread::unbound_for_ktest(process()));
        table.link_root(&parent).ok_or("parent")?;
        let child = Arc::new(UserThread::unbound_for_ktest(process()));
        let pid = table.link_child(&parent, &child, ProcessClone::FORK).map_err(|_| "child")?;
        child.set_pdeath_signal(Some(Signal::USR1));
        child.process().signal.lock().set_blocked(pid, Blocked::new(lumen_signal::SigSet::of(&[Signal::USR1])));
        parent
            .process()
            .update_creds(|_| Ok((lumen_cred::Creds::sandbox(19005, 19005, 0).unwrap(), ())))
            .map_err(|_| "drop parent")?;
        table.send_pdeathsig(pid, parent.process());
        kassert!(!child.process().thread_pending_signals(pid).contains(Signal::USR1));
        child
            .process()
            .update_creds(|_| Ok((lumen_cred::Creds::sandbox(19005, 19005, 0).unwrap(), ())))
            .map_err(|_| "same uid")?;
        child.set_pdeath_signal(Some(Signal::USR1));
        table.send_pdeathsig(pid, parent.process());
        kassert_eq!(child.process().thread_pending_signals(pid).contains(Signal::USR1), true);
        Ok(())
    }
);
