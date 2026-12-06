//! C2 background sessions, fd-3 requests, durable steps and console-only grants.
//! Request state is Lock 0; it is released before snapshots, audit and waits.
use super::{Cwd, KernelFile, Stdio};
use crate::{
    linux::{errno, process, sandbox},
    net::{
        namespace::NetNs,
        sock::{RecvDone, RecvIo, SendIo, ShutdownHow, SockKind, SockOps},
    },
    sched::{self, WaitQueue},
    shell::Ctx,
    sync::SleepMutex,
    term::Place,
};
use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::{
    fmt::Write,
    sync::atomic::{AtomicBool, AtomicU8, AtomicU32, Ordering},
};
use lumen_audit::SyncKind;
use lumen_shell::agent::{self as protocol, LINE_LIMIT, Peer, Request, Steps};
use lumen_sockabi::{Family, OptVal, SockAddr, SockOpt};
use lumen_vfs::{AccessMode, FdTable, OpenFlags, OpenGuard, PollGuard, PollMask, PollWaker, Pollable};

static CURRENT: SleepMutex<Option<Arc<Session>>> = SleepMutex::new(None);
static START: SleepMutex<()> = SleepMutex::new(());
static NEXT: AtomicU32 = AtomicU32::new(1);

pub(crate) struct Session {
    number: u32,
    pub(crate) sandbox: u32,
    pub(crate) uid: u32,
    pub(crate) ns: Arc<NetNs>,
    place: Place,
    policy: SleepMutex<String>,
    steps: SleepMutex<Steps>,
    pending: SleepMutex<Option<(u32, Peer)>>,
    request: AtomicU32,
    decision: AtomicU8,
    wait: WaitQueue,
    cancelled: AtomicBool,
    ended: AtomicBool,
    active: AtomicBool,
    pid: AtomicU32,
    pin: SleepMutex<Option<lumen_proc::PidRef>>,
    started_logged: AtomicBool,
}
impl Session {
    fn print(&self, text: &str) {
        match self.place {
            Place::Anywhere => {
                let _ = writeln!(crate::klog::LockedSerial, "{text}");
            }
            Place::Vt(vt) => {
                crate::term::write_fmt_to(vt, format_args!("{text}\n"));
            }
            Place::Window(_) => {}
        }
    }
    fn audit(&self, kind: SyncKind, body: &str) -> Result<(), &'static str> {
        crate::audit::append(kind, self.sandbox, body.as_bytes()).map(|_| ()).map_err(|_| "audit append failed")
    }
    pub(crate) fn started(&self, pid: u32) -> Result<(), String> {
        *self.pin.lock() = process::retain_pid(pid);
        self.pid.store(pid, Ordering::Release);
        self.audit(SyncKind::SessionStart, &format!("agent {}", self.number)).map_err(String::from)?;
        self.started_logged.store(true, Ordering::Release);
        log::info!(target: "agent", "agent {} started (pid {pid}, uid {}, sandbox {})", self.number, self.uid, self.sandbox);
        Ok(())
    }
    pub(crate) fn exited(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.wait.wake_all();
        if self.started_logged.load(Ordering::Acquire) && !self.ended.swap(true, Ordering::AcqRel) {
            let status = if self.audit(SyncKind::SessionEnd, "exited").is_ok() { "exited" } else { "audit_failed" };
            log::info!(target: "agent", "agent {} done: {status}", self.number);
        }
        // Descendants cannot keep the output pipe, authority or a prompt alive.
        process::signal_session(self.pid.load(Ordering::Acquire), lumen_signal::Signal::KILL);
        self.active.store(false, Ordering::Release);
    }
    fn handle(&self, request: Request) -> Result<String, &'static str> {
        if self.cancelled.load(Ordering::Acquire) || self.ended.load(Ordering::Acquire) {
            return Err("session ended");
        }
        match request {
            Request::Step { tool, hash } => self.step_with(
                &tool,
                |k| {
                    crate::shell::snap::take_snapshot(&format!("agent {} step {k}", self.number))
                        .map_err(|_| "snapshot refused")
                },
                |k, id| self.audit(SyncKind::Step, &format!("step {k} tool {tool} input_sha256 {hash} snapshot {id}")),
            ),
            Request::Grant(peer) => {
                let r = self
                    .request
                    .try_update(Ordering::Relaxed, Ordering::Relaxed, |r| r.checked_add(1))
                    .map_err(|_| "request ids exhausted")?
                    + 1;
                self.decision.store(0, Ordering::Release);
                self.audit(SyncKind::GrantRequest, &format!("request {}.{r} peer {peer}", self.number))?;
                *self.pending.lock() = Some((r, peer));
                log::info!(target: "agent", "agent {} asks to connect to {peer} (request {}.{r})", self.number, self.number);
                self.print(&protocol::prompt(self.number, r, peer));
                let wake = self.wait.wait_interruptible(None, || {
                    self.decision.load(Ordering::Acquire) != 0 || self.cancelled.load(Ordering::Acquire)
                });
                self.pending.lock().take();
                if wake == sched::Wake::Interrupted || self.cancelled.load(Ordering::Acquire) {
                    return Err("grant interrupted");
                }
                let allow = self.decision.load(Ordering::Acquire) == 1;
                let kind = if allow { SyncKind::Grant } else { SyncKind::Deny };
                self.audit(kind, &format!("request {}.{r} peer {peer}", self.number))?;
                if allow {
                    let rules = format!("{},{peer}/tcp", self.policy.lock().as_str());
                    let policy = rules.parse().map_err(|_| "peer policy")?;
                    self.ns.widen(Arc::new(policy)).map_err(|_| "policy replacement refused")?;
                    *self.policy.lock() = rules;
                }
                log::info!(target: "agent", "agent {}: request {}.{r} {} by the user", self.number, self.number, if allow { "allowed" } else { "denied" });
                Ok(format!("{{\"ok\":true,\"granted\":{allow}}}\n"))
            }
            Request::Done(summary) => {
                self.audit(SyncKind::SessionEnd, &summary)?;
                self.ended.store(true, Ordering::Release);
                log::info!(target: "agent", "agent {} done: end_turn", self.number);
                Ok(String::from("{\"ok\":true}\n"))
            }
        }
    }
    fn step_with(
        &self,
        tool: &str,
        snap: impl FnOnce(usize) -> Result<u32, &'static str>,
        audit: impl FnOnce(usize, u32) -> Result<(), &'static str>,
    ) -> Result<String, &'static str> {
        // The control file's busy flag owns this transaction. Release all
        // request/session locks before closing a gate or waiting on audit.
        let mut steps = core::mem::take(&mut *self.steps.lock());
        let result = steps.step(snap, audit);
        let k = steps.count();
        *self.steps.lock() = steps;
        let id = result.map_err(|e| e.unwrap_or("step limit reached"))?;
        log::info!(target: "agent", "agent {} step {k}: {tool} (snapshot {id})", self.number);
        Ok(format!("{{\"ok\":true,\"snapshot\":{id}}}\n"))
    }
    fn answer(&self, r: u32, peer: Option<Peer>) -> Result<(), &'static str> {
        let pending = self.pending.lock();
        let (wanted, expected) = pending.as_ref().ok_or("no pending request")?;
        if *wanted != r {
            return Err("no such request");
        }
        if peer.is_some_and(|p| p != *expected) {
            return Err("peer does not match request");
        }
        self.decision
            .compare_exchange(0, if peer.is_some() { 1 } else { 2 }, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| "request already answered")?;
        drop(pending);
        self.wait.wake_all();
        Ok(())
    }
}

struct Channel {
    owner: Option<u32>,
    input: Vec<u8>,
    busy: bool,
    reply: Vec<u8>,
    rejected: Option<(u32, Vec<u8>)>,
}
/// A private socket-backed file: existing sockfs refuses procfs reopen with
/// ENXIO, and generic read/write and readv/writev share the same framing.
pub(crate) struct AgentControl {
    session: Arc<Session>,
    state: SleepMutex<Channel>,
    poll: crate::vfs::KernelPollHead,
    readable: AtomicBool,
}

/// Install the private control descriptor at fd 3 with close-on-exec set.
/// The caller must have loaded the initial agent image already.
pub(crate) fn install_control(session: Arc<Session>) -> Result<(), u32> {
    let slot = process::reserve_current_fd().map_err(|e| e.to_errno())?;
    if slot.fd() != 3 {
        return Err(errno::EBUSY);
    }
    let file = crate::net::sock::new_socket_file(AgentControl::new(session), false)?;
    slot.install(file, true);
    Ok(())
}

impl AgentControl {
    pub(crate) fn new(session: Arc<Session>) -> Arc<Self> {
        Arc::new(Self {
            session,
            state: SleepMutex::new(Channel {
                owner: None,
                input: Vec::new(),
                busy: false,
                reply: Vec::new(),
                rejected: None,
            }),
            poll: crate::vfs::KernelPollHead::new(),
            readable: AtomicBool::new(false),
        })
    }
    fn write(&self, tid: u32, bytes: &[u8]) -> Result<usize, u32> {
        self.write_with(tid, bytes, |request| self.session.handle(request))
    }
    fn write_with(
        &self,
        tid: u32,
        bytes: &[u8],
        handle: impl FnOnce(Request) -> Result<String, &'static str>,
    ) -> Result<usize, u32> {
        if bytes.is_empty() {
            return Ok(0);
        }
        let request = {
            let mut state = self.state.lock();
            if state.busy || state.owner.is_some_and(|owner| owner != tid) {
                if state.rejected.is_some() {
                    return Err(errno::EBUSY);
                }
                state.rejected = Some((tid, b"{\"ok\":false,\"error\":\"request busy\"}\n".to_vec()));
                self.readable.store(true, Ordering::Release);
                drop(state);
                self.poll.notify(PollMask::IN);
                return Ok(bytes.len());
            }
            state.owner = Some(tid);
            if state.input.len() + bytes.len() > LINE_LIMIT
                || bytes.iter().position(|&b| b == b'\n').is_some_and(|p| p + 1 != bytes.len())
            {
                state.input.clear();
                state.busy = true;
                None
            } else {
                state.input.extend_from_slice(bytes);
                if bytes.last() != Some(&b'\n') {
                    return Ok(bytes.len());
                }
                state.busy = true;
                let request = protocol::parse(&state.input);
                state.input.clear();
                request
            }
        };
        let reply = request.ok_or("invalid request").and_then(handle);
        let reply = match reply {
            Ok(reply) => reply,
            Err(reason) => {
                self.session.cancelled.store(true, Ordering::Release);
                format!("{{\"ok\":false,\"error\":\"{reason}\"}}\n")
            }
        };
        {
            let mut state = self.state.lock();
            state.reply = reply.into_bytes();
            self.readable.store(true, Ordering::Release);
        }
        self.poll.notify(PollMask::IN);
        Ok(bytes.len())
    }
    fn read(&self, tid: u32, io: &mut RecvIo<'_>) -> Result<RecvDone, u32> {
        let mut state = self.state.lock();
        let rejected = state.rejected.as_ref().is_some_and(|(owner, _)| *owner == tid);
        let reply = if rejected {
            &mut state.rejected.as_mut().unwrap().1
        } else {
            if state.owner != Some(tid) {
                return Err(errno::EAGAIN);
            }
            &mut state.reply
        };
        if reply.is_empty() {
            return Err(errno::EAGAIN);
        }
        let n = io.iov.copy_to_user(0, reply)?;
        reply.drain(..n);
        if reply.is_empty() {
            if rejected {
                state.rejected = None;
            } else {
                state.busy = false;
                state.owner = None;
            }
        }
        self.readable.store(!state.reply.is_empty() || state.rejected.is_some(), Ordering::Release);
        Ok(RecvDone::bytes(n))
    }
}
impl Pollable for AgentControl {
    fn poll(&self, _: AccessMode, waker: Option<&Arc<dyn PollWaker>>) -> (PollMask, Option<PollGuard>) {
        // Poll callbacks must never take the request's sleeping lock.
        let guard = waker.map(|w| self.poll.subscribe(w.clone()));
        let mask = PollMask::OUT | if self.readable.load(Ordering::Acquire) { PollMask::IN } else { PollMask::EMPTY };
        (mask, guard)
    }
}
impl SockOps for AgentControl {
    fn net_namespace(&self) -> Arc<NetNs> {
        self.session.ns.clone()
    }
    fn family(&self) -> Family {
        Family::Unix
    }
    fn kind(&self) -> SockKind {
        SockKind::Stream
    }
    fn send(&self, io: &mut SendIo<'_>) -> Result<usize, u32> {
        if io.under_pipe_lock || io.named || !io.rights.is_empty() || io.creds.is_some() {
            return Err(errno::EOPNOTSUPP);
        }
        let n = io.iov.total_len();
        if n > LINE_LIMIT {
            // A bounded overlong sentinel exercises the same fail-closed framing path.
            return self.write(process::current_thread().tid(), &[b'x'; LINE_LIMIT + 1]).map(|_| n);
        }
        let mut bytes = [0; LINE_LIMIT];
        io.iov.copy_from_user(0, &mut bytes[..n])?;
        self.write(process::current_thread().tid(), &bytes[..n])
    }
    fn recv(&self, io: &mut RecvIo<'_>) -> Result<RecvDone, u32> {
        self.read(process::current_thread().tid(), io)
    }
    fn bind(&self, _: &SockAddr) -> Result<(), u32> {
        Err(errno::EOPNOTSUPP)
    }
    fn listen(&self, _: i32) -> Result<(), u32> {
        Err(errno::EOPNOTSUPP)
    }
    fn accept(&self, _: bool) -> Result<(Arc<dyn SockOps>, Option<SockAddr>), u32> {
        Err(errno::EOPNOTSUPP)
    }
    fn connect(&self, _: &SockAddr, _: bool) -> Result<(), u32> {
        Err(errno::EOPNOTSUPP)
    }
    fn disconnect(&self) -> Result<(), u32> {
        Err(errno::EOPNOTSUPP)
    }
    fn shutdown(&self, _: ShutdownHow) -> Result<(), u32> {
        Err(errno::EOPNOTSUPP)
    }
    fn local_name(&self) -> Result<SockAddr, u32> {
        Err(errno::EOPNOTSUPP)
    }
    fn peer_name(&self) -> Result<SockAddr, u32> {
        Err(errno::EOPNOTSUPP)
    }
    fn set_opt(&self, _: SockOpt, _: &OptVal) -> Result<(), u32> {
        Err(errno::EOPNOTSUPP)
    }
    fn get_opt(&self, _: SockOpt) -> Result<OptVal, u32> {
        Err(errno::EOPNOTSUPP)
    }
    fn fionread(&self) -> Result<usize, u32> {
        Ok(self.state.lock().reply.len())
    }
    fn release(&self) {
        self.session.cancelled.store(true, Ordering::Release);
        self.session.wait.wake_all();
    }
}

impl Stdio {
    /// Only a null reader and two references to one output pipe enter the child.
    pub(crate) fn agent(writer: KernelFile) -> Result<Self, lumen_vfs::VfsError> {
        let root = Self::root()?;
        let cwd = Cwd::new(OpenGuard::try_from_path(&root)?, b"/")?;
        let mut fds = FdTable::new();
        drop(fds.insert_at(0, Arc::new(super::open_kernel_file(b"/dev/null", OpenFlags::O_RDONLY, 0)?), false)?);
        let writer = Arc::new(writer);
        drop(fds.insert_at(1, writer.clone(), false)?);
        drop(fds.insert_at(2, writer.clone(), false)?);
        writer.inc_fd_ref();
        Ok(Self { fds, cwd })
    }
}

pub(crate) fn drain(session: Arc<Session>, reader: KernelFile) {
    let mut line = Vec::new();
    loop {
        let mut chunk = [0; 512];
        let n = match reader.pipe().expect("agent output pipe").read_with(chunk.len(), false, |off, bytes| {
            chunk[off..off + bytes.len()].copy_from_slice(bytes);
            bytes.len()
        }) {
            Ok(n) => n as usize,
            Err(_) => break,
        };
        if n == 0 {
            break;
        }
        for &byte in &chunk[..n] {
            if byte == b'\n' || line.len() == 512 {
                session.print(&format!("[agent {}] {}", session.number, protocol::escaped(&line)));
                line.clear();
            }
            if byte != b'\n' {
                line.push(byte);
            }
        }
    }
    if !line.is_empty() {
        session.print(&format!("[agent {}] {}", session.number, protocol::escaped(&line)));
    }
    drop(reader);
}

fn selected() -> Result<Arc<Session>, &'static str> {
    CURRENT.lock().clone().ok_or("no agent session")
}
fn request_id(s: &str) -> Option<(u32, u32)> {
    let (n, r) = s.split_once('.')?;
    Some((n.parse().ok()?, r.parse().ok()?))
}

#[cfg_attr(feature = "ktest", allow(dead_code))]
pub fn command(ctx: &mut Ctx<'_>, args: &[String]) {
    if ctx.piped() {
        return ctx.fail("agent: not in a pipeline");
    }
    if let Err(reason) = command_inner(ctx, args) {
        ctx.fail(format_args!("agent: {reason}"));
    }
}
fn command_inner(ctx: &mut Ctx<'_>, args: &[String]) -> Result<(), String> {
    match args {
        [op, n] if op == "stop" => {
            let s = selected()?;
            if n.parse::<u32>().ok() != Some(s.number) {
                return Err("no such agent".into());
            }
            s.cancelled.store(true, Ordering::Release);
            s.wait.wake_all();
            process::signal_session(s.pid.load(Ordering::Acquire), lumen_signal::Signal::KILL);
            return Ok(());
        }
        [op, id] | [op, id, _] if op == "allow" || op == "deny" => {
            let s = selected()?;
            let (n, r) = request_id(id).ok_or("expected N.R")?;
            if n != s.number {
                return Err("no such agent".into());
            }
            let peer = if op == "allow" {
                Some(Peer::parse(args.get(2).ok_or("repeat the peer")?).ok_or("invalid peer")?)
            } else {
                if args.len() != 2 {
                    return Err("deny takes N.R only".into());
                }
                None
            };
            s.answer(r, peer)?;
            return Ok(());
        }
        [op, ..] if op == "undo" => {
            let s = selected()?;
            s.print("agent undo restores the whole volume, including changes by other processes");
            let steps = s.steps.lock();
            let k = match &args[1..] {
                [] => steps.count(),
                [x] if x == "all" => 1,
                [x] => x.parse().map_err(|_| "expected step K or all")?,
                _ => return Err("expected undo [K|all]".into()),
            };
            let id = steps.snapshot(k).ok_or("no such step")?;
            drop(steps);
            // Preflight appends before changing the volume; completion is logged after undo.
            crate::audit::head()
                .map_err(|_| "audit unavailable")?
                .1
                .map_or(Ok(()), |_| Err("audit refuses appends"))?;
            crate::shell::snap::live_undo(lumen_snap::UndoTarget::Id(id))?;
            s.audit(SyncKind::Undo, &format!("step {k} snapshot {id}"))?;
            let _ = writeln!(ctx.out, "agent: restored step {k} (snapshot {id}; whole volume)");
            return Ok(());
        }
        _ => {}
    }
    let mut api = None;
    let mut memory = 512 * 1024 * 1024 / 4096;
    let mut memory_seen = false;
    let mut i = 0;
    while args.get(i).is_some_and(|s| s != "--") {
        let value = args.get(i + 1).ok_or("missing option value")?;
        match args[i].as_str() {
            "--api" if api.is_none() => api = Some(Peer::parse(value).ok_or("expected exact IPv4:port")?),
            "--mem" if !memory_seen => {
                memory = sandbox::memory_limit(value).ok_or("invalid memory size")?;
                memory_seen = true;
            }
            _ => return Err("expected --api A:P [--mem SIZE] -- task".into()),
        }
        i += 2;
    }
    let api = api.ok_or("expected --api A:P [--mem SIZE] -- task")?;
    if args.get(i).is_none() || args.len() == i + 1 {
        return Err("missing task".into());
    }
    let _start = START.lock();
    if CURRENT.lock().as_ref().is_some_and(|s| s.active.load(Ordering::Acquire)) {
        return Err("an agent is already active".into());
    }
    let fs = crate::vfs::root_ext4().ok_or("no ext4 root")?;
    let snap = fs.snap_device().ok_or("no snapshot store")?;
    if !protocol::can_start(snap.status().layer_count) {
        return Err("requires at least 61 free layers".into());
    }
    let place = ctx.out.place();
    if matches!(place, Place::Window(_)) {
        return Err("use serial or a virtual terminal".into());
    }
    let (sandbox, uid) = sandbox::agent_identity()?;
    let policy = format!("{api}/tcp").parse().map_err(|_| "invalid api peer")?;
    let ns = NetNs::new(u64::from(sandbox), Some(Arc::new(policy))).map_err(|_| "network namespace allocation")?;
    let s = Arc::new(Session {
        number: NEXT.fetch_add(1, Ordering::Relaxed),
        sandbox,
        uid,
        ns,
        place,
        policy: SleepMutex::new(format!("{api}/tcp")),
        steps: SleepMutex::new(Steps::default()),
        pending: SleepMutex::new(None),
        request: AtomicU32::new(0),
        decision: AtomicU8::new(0),
        wait: WaitQueue::new(),
        cancelled: AtomicBool::new(false),
        ended: AtomicBool::new(false),
        active: AtomicBool::new(true),
        pid: AtomicU32::new(0),
        pin: SleepMutex::new(None),
        started_logged: AtomicBool::new(false),
    });
    sandbox::launch_agent(s.clone(), api, memory, args[i + 1..].join(" "))?;
    let number = s.number;
    let retired = CURRENT.lock().replace(s);
    drop(retired);
    let _ = writeln!(ctx.out, "agent {number} started");
    Ok(())
}

#[cfg(feature = "ktest")]
mod tests {
    use super::*;
    use crate::net::sock::UserIovec;
    use crate::{kassert, kassert_eq};
    fn session() -> Arc<Session> {
        Arc::new(Session {
            number: 1,
            sandbox: 123,
            uid: 100123,
            ns: NetNs::initial(),
            place: Place::Anywhere,
            policy: SleepMutex::new(String::from("10.0.2.100:8443/tcp")),
            steps: SleepMutex::new(Steps::default()),
            pending: SleepMutex::new(None),
            request: AtomicU32::new(0),
            decision: AtomicU8::new(0),
            wait: WaitQueue::new(),
            cancelled: AtomicBool::new(false),
            ended: AtomicBool::new(false),
            active: AtomicBool::new(true),
            pid: AtomicU32::new(0),
            pin: SleepMutex::new(None),
            started_logged: AtomicBool::new(false),
        })
    }
    fn reply(control: &AgentControl, tid: u32) -> Result<String, &'static str> {
        let mut bytes = [0; LINE_LIMIT];
        let n = control
            .read(tid, &mut RecvIo { iov: UserIovec::from_kernel_output(&mut bytes), flags: 0, nonblock: false })
            .map_err(|_| "reply read")?
            .bytes;
        String::from_utf8(bytes[..n].to_vec()).map_err(|_| "reply UTF8")
    }
    const STEP: &[u8] = b"{\"op\":\"step\",\"tool\":\"write_file\",\"input_sha256\":\"0000000000000000000000000000000000000000000000000000000000000000\"}\n";

    crate::ktest!(
        fn agent_control_framing_and_4k_limit() {
            let c = AgentControl::new(session());
            kassert_eq!(c.write_with(1, &STEP[..5], |_| panic!("incomplete request")), Ok(5));
            kassert!(c.state.lock().reply.is_empty());
            c.write_with(1, &STEP[5..], |r| {
                kassert!(matches!(r, Request::Step { .. }));
                Ok("{\"ok\":true}\n".into())
            })
            .map_err(|_| "complete")?;
            kassert_eq!(reply(&c, 1)?, "{\"ok\":true}\n");
            let mut exact = alloc::vec![b' ';LINE_LIMIT-STEP.len()];
            exact.extend_from_slice(STEP);
            c.write_with(1, &exact, |_| Ok("{\"ok\":true}\n".into())).map_err(|_| "exact")?;
            kassert_eq!(reply(&c, 1)?, "{\"ok\":true}\n");
            exact.insert(0, b' ');
            c.write_with(1, &exact, |_| panic!("overlong dispatched")).map_err(|_| "overlong")?;
            kassert!(reply(&c, 1)?.contains("\"ok\":false"));
            kassert!(c.session.cancelled.load(Ordering::Acquire));
            Ok(())
        }
    );

    crate::ktest!(
        fn agent_step_reply_follows_snapshot() {
            let fixture = crate::vfs::ext4::ktest_util::snap_ext4(0x91, 64, 64, 500, false)?;
            let c = AgentControl::new(session());
            c.write_with(1, STEP, |_| {
                kassert!(c.state.try_lock().is_some());
                kassert!(c.state.lock().reply.is_empty());
                c.session.step_with(
                    "write_file",
                    |_| {
                        crate::shell::snap::take_snapshot_on(&fixture.fs, &fixture.snap, "agent 1 step 1")
                            .map_err(|_| "snap")
                    },
                    |_, id| {
                        kassert_eq!(fixture.snap.status().open_layer_id, Some(id));
                        kassert!(c.state.lock().reply.is_empty());
                        Ok(())
                    },
                )
            })
            .map_err(|_| "write")?;
            kassert_eq!(fixture.snap.status().layer_count, 1);
            kassert_eq!(reply(&c, 1)?, "{\"ok\":true,\"snapshot\":1}\n");
            c.write_with(1, STEP, |_| {
                c.session.step_with(
                    "write_file",
                    |_| {
                        crate::shell::snap::take_snapshot_on(&fixture.fs, &fixture.snap, "agent 1 step 2")
                            .map_err(|_| "snap")
                    },
                    |_, _| Err("audit append failed"),
                )
            })
            .map_err(|_| "failed audit write")?;
            kassert!(reply(&c, 1)?.contains("audit append failed"));
            kassert_eq!(fixture.snap.status().layer_count, 2);
            kassert_eq!(c.session.steps.lock().count(), 1);
            kassert!(c.session.cancelled.load(Ordering::Acquire));
            Ok(())
        }
    );

    crate::ktest!(
        fn agent_refused_snapshot_fails_closed() {
            let fixture = crate::vfs::ext4::ktest_util::snap_ext4(0x92, 64, 64, 501, false)?;
            for _ in 0..64 {
                fixture.snap.take_snapshot("full", 0).map_err(|_| "fill layers")?;
            }
            let c = AgentControl::new(session());
            c.write_with(1, STEP, |_| {
                c.session.step_with(
                    "write_file",
                    |_| {
                        crate::shell::snap::take_snapshot_on(&fixture.fs, &fixture.snap, "refused")
                            .map_err(|_| "snapshot refused")
                    },
                    |_, _| panic!("audit after refused snap"),
                )
            })
            .map_err(|_| "write")?;
            kassert!(reply(&c, 1)?.contains("snapshot refused"));
            kassert_eq!(fixture.snap.status().layer_count, 64);
            c.write(1, STEP).map_err(|_| "retry")?;
            kassert!(reply(&c, 1)?.contains("session ended"));
            Ok(())
        }
    );

    crate::ktest!(
        fn agent_control_cloexec_and_proc_reopen() {
            process::in_test_process(|pid| {
                install_control(session()).map_err(|_| "install control")?;
                kassert_eq!(process::current_cloexec(3), Ok(true));
                let path = format!("/proc/{pid}/fd/3\0");
                crate::user::copy_to_user(process::KTEST_USER_VA, path.as_bytes()).map_err(|_| "proc path")?;
                let mut frame = crate::arch::syscall::SyscallFrame {
                    rax: u64::from(crate::linux::general::__NR_openat),
                    rdi: crate::linux::general::AT_FDCWD as u64,
                    rsi: process::KTEST_USER_VA,
                    rdx: u64::from(OpenFlags::O_RDWR),
                    ..Default::default()
                };
                crate::linux::syscall::dispatch(&mut frame);
                kassert_eq!(frame.rax, (-(errno::ENXIO as i64)) as u64);
                process::finish_exec();
                kassert!(process::current_io_file(3).is_none());
                Ok(())
            })?
        }
    );

    crate::ktest!(
        fn agent_null_stdin_session_and_no_console() {
            process::in_test_process(|pid| {
                let (reader, writer) = crate::linux::pipe::new_pipe(false).map_err(|_| "pipe")?;
                struct Uninstalled(Stdio);
                impl Drop for Uninstalled {
                    fn drop(&mut self) {
                        for entry in self.0.fds.drain_all() {
                            entry.file.dec_fd_ref();
                        }
                    }
                }
                let owned = Uninstalled(Stdio::agent(writer).map_err(|_| "stdio")?);
                let stdio = &owned.0;
                let file = &stdio.fds.get(0).ok_or("stdin")?.file;
                kassert!(!file.inode().is_tty());
                kassert_eq!(file.read_at(0, &mut [0; 8]), Ok(0));
                kassert!(stdio.fds.get(1).ok_or("stdout")?.file.pipe().is_some());
                kassert!(Arc::ptr_eq(&stdio.fds.get(1).unwrap().file, &stdio.fds.get(2).unwrap().file));
                kassert_eq!(process::getsid(0), Ok(pid));
                kassert!(process::current_process().controlling_tty().is_none());
                let tty = crate::tty::console(&process::ConsoleIo::Serial).ok_or("console")?;
                let p = process::current_process();
                p.update_creds(|_| Ok((lumen_cred::Creds::sandbox(100123, 100123, 0).unwrap(), ())))
                    .map_err(|_| "creds")?;
                // TIOCSCTTY cannot steal the console through a write-only description.
                kassert_eq!(tty.ioctl(false, crate::linux::ioctl::TIOCSCTTY, 1, false), Err(errno::EPERM));
                drop(owned);
                drop(reader);
                Ok(())
            })?
        }
    );

    crate::ktest!(
        fn agent_second_concurrent_request_is_refused() {
            let c = AgentControl::new(session());
            let child = c.clone();
            let arrived = Arc::new(AtomicBool::new(false));
            let entered = arrived.clone();
            let release = Arc::new(AtomicBool::new(false));
            let go = release.clone();
            let worker = sched::spawn("agent-request", move || {
                child
                    .write_with(1, STEP, |_| {
                        entered.store(true, Ordering::Release);
                        while !go.load(Ordering::Acquire) {
                            sched::yield_now();
                        }
                        Ok("{\"ok\":true}\n".into())
                    })
                    .expect("first write");
            })
            .map_err(|_| "worker")?;
            while !arrived.load(Ordering::Acquire) {
                sched::yield_now();
            }
            let result = c.write_with(2, STEP, |_| panic!("second dispatched"));
            let denied = reply(&c, 2);
            let pending = c.state.lock().reply.is_empty();
            release.store(true, Ordering::Release);
            sched::join_bounded(worker)?;
            kassert_eq!(result, Ok(STEP.len()));
            kassert!(denied?.contains("request busy"));
            kassert!(pending);
            kassert_eq!(reply(&c, 1)?, "{\"ok\":true}\n");
            Ok(())
        }
    );

    crate::ktest!(
        fn agent_grant_requires_repeated_peer_and_one_answer() {
            let s = session();
            let peer = Peer::parse("10.0.2.100:80").unwrap();
            *s.pending.lock() = Some((2, peer));
            kassert!(s.answer(2, Peer::parse("10.0.2.100:81")).is_err());
            kassert_eq!(s.decision.load(Ordering::Acquire), 0);
            kassert!(s.answer(1, Some(peer)).is_err());
            kassert_eq!(s.answer(2, Some(peer)), Ok(()));
            kassert_eq!(s.decision.load(Ordering::Acquire), 1);
            kassert!(s.answer(2, None).is_err());
            Ok(())
        }
    );
}
