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
    sync::atomic::{AtomicBool, AtomicU32, Ordering},
};
use lumen_audit::SyncKind;
use lumen_net::{
    IpAddress,
    namespace::{IpPrefix, NetPolicy, Peer as NetPeer, Protocol},
};
use lumen_shell::agent::{self as protocol, LINE_LIMIT, Peer, Request, Steps};
use lumen_sockabi::{Family, MSG_PEEK, OptVal, SockAddr, SockOpt};
use lumen_vfs::{AccessMode, FdTable, OpenFlags, OpenGuard, PollGuard, PollMask, PollWaker, Pollable};

static CURRENT: SleepMutex<Option<Arc<Session>>> = SleepMutex::new(None);
static START: SleepMutex<()> = SleepMutex::new(());
static NEXT: AtomicU32 = AtomicU32::new(1);

const DEFAULT_MEMORY_PAGES: u64 = 512 * 1024 * 1024 / 4096;
const DEFAULT_STORE_BLOCKS: u64 = 64 * 1024 * 1024 / 4096;
const BUSY_REPLY: &[u8] = b"{\"ok\":false,\"error\":\"request busy\"}\n";
const WAIT_SLEEP_NS: u64 = 1_000_000;
const KILL_WARN_ROUNDS: u32 = 5_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Decision {
    Waiting,
    Allow,
    Deny,
}

struct Pending {
    r: u32,
    peer: Peer,
    decision: Decision,
}

fn net_peer(peer: Peer) -> Result<NetPeer, &'static str> {
    let addr = IpAddress::Ipv4(peer.address.into());
    let net = IpPrefix::new(addr, 32).map_err(|_| "peer policy")?;
    Ok(NetPeer { net, ports: peer.port..=peer.port, proto: Protocol::Tcp })
}

fn widen_policy(ns: &NetNs, peer: Peer) -> Result<Arc<NetPolicy>, &'static str> {
    let rule = net_peer(peer)?;
    let next = match ns.policy() {
        Some(current) => current.with(rule).map_err(|_| "peer policy")?,
        None => NetPolicy::new(alloc::vec![rule]).map_err(|_| "peer policy")?,
    };
    Ok(Arc::new(next))
}

fn kill_uid(uid: u32) {
    debug_assert!(process::try_current_thread().is_none_or(|t| !t.process().has_uid(uid)));
    let mut rounds: u32 = 0;
    let mut warned = false;
    loop {
        let signaled = process::signal_uid(uid, lumen_signal::Signal::KILL);
        if signaled == 0 && !sandbox::uid_in_use(uid) {
            break;
        }
        rounds = rounds.saturating_add(1);
        if !warned && rounds == KILL_WARN_ROUNDS {
            log::warn!(target: "agent", "agent teardown for uid {uid} is still waiting for processes to exit");
            warned = true;
        }
        crate::time::sleep(WAIT_SLEEP_NS);
    }
}

pub(crate) struct Session {
    pub(crate) number: u32,
    pub(crate) sandbox: u32,
    pub(crate) uid: u32,
    pub(crate) ns: Arc<NetNs>,
    place: Place,
    steps: SleepMutex<Steps>,
    pending: SleepMutex<Option<Pending>>,
    request: AtomicU32,
    answered: AtomicBool,
    wait: WaitQueue,
    cancelled: AtomicBool,
    ended: AtomicBool,
    end_recorded: AtomicBool,
    active: AtomicBool,
    started_logged: AtomicBool,
}
impl Session {
    fn new(number: u32, sandbox: u32, uid: u32, ns: Arc<NetNs>, place: Place) -> Arc<Self> {
        Arc::new(Self {
            number,
            sandbox,
            uid,
            ns,
            place,
            steps: SleepMutex::new(Steps::default()),
            pending: SleepMutex::new(None),
            request: AtomicU32::new(0),
            answered: AtomicBool::new(false),
            wait: WaitQueue::new(),
            cancelled: AtomicBool::new(false),
            ended: AtomicBool::new(false),
            end_recorded: AtomicBool::new(false),
            active: AtomicBool::new(true),
            started_logged: AtomicBool::new(false),
        })
    }
    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.wait.wake_all();
    }
    pub(crate) fn print(&self, text: &str) {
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
        self.audit(SyncKind::SessionStart, &format!("agent {}", self.number)).map_err(String::from)?;
        self.started_logged.store(true, Ordering::Release);
        log::info!(target: "agent", "agent {} started (pid {pid}, uid {}, sandbox {})", self.number, self.uid, self.sandbox);
        Ok(())
    }
    pub(crate) fn exited(&self) {
        self.cancel();
        // Kill every live process carrying this session's unique sandbox UID
        // (including descendants that called setsid) before appending session_end,
        // so a hung audit store cannot keep them alive.
        kill_uid(self.uid);
        let started = self.started_logged.load(Ordering::Acquire);
        if started && !self.ended.swap(true, Ordering::AcqRel) {
            let status = if self.audit(SyncKind::SessionEnd, "exited").is_ok() { "exited" } else { "audit_failed" };
            log::info!(target: "agent", "agent {} done: {status}", self.number);
            self.end_recorded.store(true, Ordering::Release);
        }
        if !started || self.end_recorded.load(Ordering::Acquire) {
            self.active.store(false, Ordering::Release);
        }
    }
    fn done_with(
        &self,
        summary: &str,
        audit: impl FnOnce(SyncKind, &str) -> Result<(), &'static str>,
    ) -> Result<String, &'static str> {
        if self.ended.swap(true, Ordering::AcqRel) {
            return Err("session ended");
        }
        let result = audit(SyncKind::SessionEnd, &format!("end_turn {summary}"));
        self.end_recorded.store(true, Ordering::Release);
        if let Err(error) = result {
            log::info!(target: "agent", "agent {} done: audit_failed", self.number);
            self.cancel();
            return Err(error);
        }
        log::info!(target: "agent", "agent {} done: end_turn", self.number);
        Ok(String::from("{\"ok\":true}\n"))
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
            Request::Grant(peer) => self.grant(peer),
            Request::Done(summary) => self.done_with(&summary, |k, b| self.audit(k, b)),
        }
    }
    fn grant(&self, peer: Peer) -> Result<String, &'static str> {
        self.grant_with(peer, |kind, body| self.audit(kind, body))
    }
    fn grant_with(
        &self,
        peer: Peer,
        mut audit: impl FnMut(SyncKind, &str) -> Result<(), &'static str>,
    ) -> Result<String, &'static str> {
        let r = self
            .request
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |r| r.checked_add(1))
            .map_err(|_| "request ids exhausted")?
            + 1;
        audit(SyncKind::GrantRequest, &format!("request {}.{r} peer {peer}", self.number))?;
        {
            let mut pending = self.pending.lock();
            self.answered.store(false, Ordering::Release);
            *pending = Some(Pending { r, peer, decision: Decision::Waiting });
        }
        log::info!(target: "agent", "agent {} asks to connect to {peer} (request {}.{r})", self.number, self.number);
        self.print(&protocol::prompt(self.number, r, peer));
        let wake = self
            .wait
            .wait_killable(None, || self.answered.load(Ordering::Acquire) || self.cancelled.load(Ordering::Acquire));
        let decision = self.pending.lock().take().map_or(Decision::Waiting, |p| p.decision);
        let interrupted = wake == sched::Wake::Interrupted || self.cancelled.load(Ordering::Acquire);
        let allow = match decision {
            Decision::Allow if !interrupted => true,
            Decision::Deny if !interrupted => false,
            _ => {
                if let Err(err) =
                    audit(SyncKind::Deny, &format!("request {}.{r} peer {peer} reason interrupted", self.number))
                {
                    log::warn!(
                        target: "agent",
                        "agent {}: failed to audit interrupted deny for request {}.{r}: {err}",
                        self.number,
                        self.number
                    );
                }
                return Err("grant interrupted");
            }
        };
        let widened = if allow {
            let next = widen_policy(&self.ns, peer).and_then(|next| {
                // Confirm the superset check before appending `grant` to the audit log.
                if self.ns.policy().as_ref().is_some_and(|before| !next.is_superset_of(before)) {
                    Err("policy replacement refused")
                } else {
                    Ok(next)
                }
            });
            match next {
                Ok(next) => Some(next),
                Err(err) => {
                    if let Err(aerr) =
                        audit(SyncKind::Deny, &format!("request {}.{r} peer {peer} reason policy", self.number))
                    {
                        log::warn!(
                            target: "agent",
                            "agent {}: failed to audit policy deny for request {}.{r}: {aerr}",
                            self.number,
                            self.number
                        );
                    }
                    return Err(err);
                }
            }
        } else {
            None
        };
        let kind = if allow { SyncKind::Grant } else { SyncKind::Deny };
        audit(kind, &format!("request {}.{r} peer {peer}", self.number))?;
        if let Some(policy) = widened {
            self.ns.widen(policy).map_err(|_| "policy replacement refused")?;
        }
        log::info!(target: "agent", "agent {}: request {}.{r} {} by the user", self.number, self.number, if allow { "allowed" } else { "denied" });
        Ok(format!("{{\"ok\":true,\"granted\":{allow}}}\n"))
    }
    fn step_with(
        &self,
        tool: &str,
        snap: impl FnOnce(usize) -> Result<u32, &'static str>,
        audit: impl FnOnce(usize, u32) -> Result<(), &'static str>,
    ) -> Result<String, &'static str> {
        // The control file's busy flag owns this transaction. Release all
        // request/session locks before closing a gate or waiting on audit,
        // keeping earlier step mappings visible to a concurrent `agent undo`.
        let k = self.steps.lock().begin().ok_or("step limit reached")?;
        match snap(k).and_then(|id| audit(k, id).map(|()| id)) {
            Ok(id) => {
                self.steps.lock().commit(id);
                log::info!(target: "agent", "agent {} step {k}: {tool} (snapshot {id})", self.number);
                Ok(format!("{{\"ok\":true,\"snapshot\":{id}}}\n"))
            }
            Err(error) => {
                self.steps.lock().fail();
                Err(error)
            }
        }
    }
    fn answer(&self, r: u32, peer: Option<Peer>) -> Result<(), &'static str> {
        let mut pending = self.pending.lock();
        let entry = pending.as_mut().ok_or("no pending request")?;
        if entry.r != r {
            return Err("no such request");
        }
        if peer.is_some_and(|p| p != entry.peer) {
            return Err("peer does not match request");
        }
        if entry.decision != Decision::Waiting {
            return Err("request already answered");
        }
        entry.decision = if peer.is_some() { Decision::Allow } else { Decision::Deny };
        self.answered.store(true, Ordering::Release);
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
    rejected: Option<(u32, &'static [u8])>,
}
/// A private socket-backed file: existing sockfs refuses procfs reopen with
/// ENXIO, and generic read/write and readv/writev share the same framing.
pub(crate) struct AgentControl {
    session: Arc<Session>,
    state: SleepMutex<Channel>,
    poll: crate::vfs::KernelPollHead,
    reply_owner: AtomicU32,
    rejected_owner: AtomicU32,
}

/// Install the private control descriptor at fd 3 with close-on-exec set.
/// The caller must have loaded the initial agent image already.
///
/// **Lumen departs** from POSIX stream-socket semantics on fd 3:
/// - replies are per-thread (`owner` tid for the active request, `rejected` tid
///   for a concurrent caller's busy refusal);
/// - a blocking read with no reply for the calling thread returns `EAGAIN`, and
///   `send` ignores `O_NONBLOCK` (Node uses synchronous write-then-read RPC);
/// - `MSG_PEEK` returns `EOPNOTSUPP`;
/// - `fionread` and `poll` report readability only for the calling thread's reply.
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
            reply_owner: AtomicU32::new(0),
            rejected_owner: AtomicU32::new(0),
        })
    }
    fn sync_readable(&self, state: &Channel) {
        self.reply_owner.store(if state.reply.is_empty() { 0 } else { state.owner.unwrap_or(0) }, Ordering::Release);
        self.rejected_owner.store(state.rejected.map_or(0, |(owner, _)| owner), Ordering::Release);
    }
    fn prune_dead_owner(state: &mut Channel, alive: impl Fn(u32) -> bool) {
        if state.rejected.is_some_and(|(owner, _)| !alive(owner)) {
            state.rejected = None;
        }
        if state.owner.is_some_and(|owner| !alive(owner)) && (!state.busy || !state.reply.is_empty()) {
            state.owner = None;
            state.input.clear();
            state.reply.clear();
            state.busy = false;
        }
    }
    fn write(&self, tid: u32, bytes: &[u8]) -> Result<usize, u32> {
        self.write_chunk(tid, Some(bytes), bytes.len(), process::thread_exists, |request| self.session.handle(request))
    }
    fn write_overlong(&self, tid: u32, len: usize) -> Result<usize, u32> {
        self.write_chunk(tid, None, len, process::thread_exists, |request| self.session.handle(request))
    }
    #[cfg(feature = "ktest")]
    fn write_with(
        &self,
        tid: u32,
        bytes: &[u8],
        handle: impl FnOnce(Request) -> Result<String, &'static str>,
    ) -> Result<usize, u32> {
        self.write_chunk(tid, Some(bytes), bytes.len(), |_| true, handle)
    }
    fn write_chunk(
        &self,
        tid: u32,
        bytes: Option<&[u8]>,
        len: usize,
        alive: impl Fn(u32) -> bool,
        handle: impl FnOnce(Request) -> Result<String, &'static str>,
    ) -> Result<usize, u32> {
        if len == 0 {
            return Ok(0);
        }
        let request = {
            let mut state = self.state.lock();
            Self::prune_dead_owner(&mut state, alive);
            if state.busy || state.owner.is_some_and(|owner| owner != tid) {
                if state.rejected.is_some() {
                    self.sync_readable(&state);
                    return Err(errno::EBUSY);
                }
                state.rejected = Some((tid, BUSY_REPLY));
                self.sync_readable(&state);
                drop(state);
                self.poll.notify(PollMask::IN);
                return Ok(len);
            }
            state.owner = Some(tid);
            match bytes.filter(|b| {
                state.input.len() + b.len() <= LINE_LIMIT
                    && b.iter().position(|&c| c == b'\n').is_none_or(|p| p + 1 == b.len())
            }) {
                None => {
                    state.input.clear();
                    state.busy = true;
                    None
                }
                Some(bytes) => {
                    state.input.extend_from_slice(bytes);
                    if bytes.last() != Some(&b'\n') {
                        self.sync_readable(&state);
                        return Ok(len);
                    }
                    state.busy = true;
                    let request = protocol::parse(&state.input);
                    state.input.clear();
                    request
                }
            }
        };
        let reply = request.ok_or("invalid request").and_then(handle);
        let reply = match reply {
            Ok(reply) => reply,
            Err(reason) => {
                self.session.cancel();
                format!("{{\"ok\":false,\"error\":\"{reason}\"}}\n")
            }
        };
        {
            let mut state = self.state.lock();
            state.reply = reply.into_bytes();
            self.sync_readable(&state);
        }
        self.poll.notify(PollMask::IN);
        Ok(len)
    }
    fn read_with(&self, tid: u32, io: &mut RecvIo<'_>, alive: impl Fn(u32) -> bool) -> Result<RecvDone, u32> {
        if io.flags & MSG_PEEK != 0 {
            return Err(errno::EOPNOTSUPP);
        }
        let mut state = self.state.lock();
        Self::prune_dead_owner(&mut state, alive);
        let n = if let Some((owner, reply)) = state.rejected.as_mut()
            && *owner == tid
        {
            let n = io.iov.copy_to_user(0, reply)?;
            *reply = &reply[n..];
            if reply.is_empty() {
                state.rejected = None;
            }
            n
        } else {
            if state.owner != Some(tid) || state.reply.is_empty() {
                self.sync_readable(&state);
                return Err(errno::EAGAIN);
            }
            let n = io.iov.copy_to_user(0, &state.reply)?;
            state.reply.drain(..n);
            if state.reply.is_empty() {
                state.busy = false;
                state.owner = None;
            }
            n
        };
        self.sync_readable(&state);
        Ok(RecvDone::bytes(n))
    }
    fn read(&self, tid: u32, io: &mut RecvIo<'_>) -> Result<RecvDone, u32> {
        self.read_with(tid, io, process::thread_exists)
    }
}
impl Pollable for AgentControl {
    fn poll(&self, _: AccessMode, waker: Option<&Arc<dyn PollWaker>>) -> (PollMask, Option<PollGuard>) {
        // Poll callbacks must never take the request's sleeping lock.
        let guard = waker.map(|w| self.poll.subscribe(w.clone()));
        let tid = process::try_current_thread().map_or(0, |t| t.tid());
        let readable = tid != 0
            && (self.reply_owner.load(Ordering::Acquire) == tid || self.rejected_owner.load(Ordering::Acquire) == tid);
        let mask = PollMask::OUT | if readable { PollMask::IN } else { PollMask::EMPTY };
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
            return self.write_overlong(process::current_thread().tid(), n);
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
        let tid = process::current_thread().tid();
        let state = self.state.lock();
        if let Some((owner, reply)) = state.rejected
            && owner == tid
        {
            return Ok(reply.len());
        }
        Ok(if state.owner == Some(tid) { state.reply.len() } else { 0 })
    }
    fn release(&self) {
        self.session.cancel();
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
    let pipe = reader.pipe().expect("agent output pipe");
    let mut lines = protocol::OutputLines::new(session.number);
    loop {
        let mut chunk = [0; 512];
        let n = match pipe.read_with(chunk.len(), false, |off, bytes| {
            chunk[off..off + bytes.len()].copy_from_slice(bytes);
            bytes.len()
        }) {
            Ok(n) => n as usize,
            Err(_) => break,
        };
        if n == 0 {
            break;
        }
        lines.push(&chunk[..n], |line| session.print(&line));
    }
    lines.finish(|line| session.print(&line));
}

fn selected() -> Result<Arc<Session>, &'static str> {
    CURRENT.lock().clone().ok_or("no agent session")
}
fn request_id(s: &str) -> Option<(u32, u32)> {
    let (n, r) = s.split_once('.')?;
    Some((protocol::decimal(n)?, protocol::decimal(r)?))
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
fn command_no_ctx(args: &[String]) -> Option<Result<(), String>> {
    match args {
        [op, n] if op == "stop" => Some(stop(n)),
        [op, ..] if op == "stop" => Some(Err("expected agent stop N".into())),
        [op, id] | [op, id, _] if op == "allow" || op == "deny" => Some(answer_cmd(op, id, args.get(2))),
        [op, ..] if op == "allow" || op == "deny" => Some(Err("expected agent allow N.R A:P | agent deny N.R".into())),
        _ => None,
    }
}
fn command_inner(ctx: &mut Ctx<'_>, args: &[String]) -> Result<(), String> {
    if let Some(result) = command_no_ctx(args) {
        return result;
    }
    match args {
        [op, rest @ ..] if op == "undo" => undo(ctx, rest),
        _ => start(ctx, args),
    }
}

fn stop(n: &str) -> Result<(), String> {
    let s = selected()?;
    if protocol::decimal::<u32>(n) != Some(s.number) {
        return Err("no such agent".into());
    }
    if !s.active.load(Ordering::Acquire) {
        return Err(format!("agent {} is not running", s.number));
    }
    s.exited();
    while s.active.load(Ordering::Acquire) {
        crate::time::sleep(WAIT_SLEEP_NS);
    }
    Ok(())
}

fn answer_cmd(op: &str, id: &str, peer_arg: Option<&String>) -> Result<(), String> {
    let s = selected()?;
    let (n, r) = request_id(id).ok_or("expected N.R")?;
    if n != s.number {
        return Err("no such agent".into());
    }
    let peer = if op == "allow" {
        Some(Peer::parse(peer_arg.ok_or("repeat the peer")?).ok_or("invalid peer")?)
    } else {
        if peer_arg.is_some() {
            return Err("deny takes N.R only".into());
        }
        None
    };
    s.answer(r, peer)?;
    Ok(())
}

fn undo(ctx: &mut Ctx<'_>, args: &[String]) -> Result<(), String> {
    let _ = writeln!(ctx.out, "agent undo restores the whole volume, including changes by other processes");
    let s = selected()?;
    let (k, id) = {
        let steps = s.steps.lock();
        protocol::select_undo(args, &steps)?
    };
    // Preflight appends before changing the volume; completion is logged after undo.
    if crate::audit::head().map_err(|_| "audit unavailable")?.1.is_some() {
        return Err("audit refuses appends".into());
    }
    crate::shell::snap::live_undo(lumen_snap::UndoTarget::Id(id))?;
    s.audit(SyncKind::Undo, &format!("step {k} snapshot {id}"))?;
    let _ = writeln!(ctx.out, "agent: restored step {k} (snapshot {id}; whole volume)");
    Ok(())
}

fn start(ctx: &mut Ctx<'_>, args: &[String]) -> Result<(), String> {
    let number = start_with(ctx.out.place(), args, |place, api, limits, task| {
        let fs = crate::vfs::root_ext4().ok_or("no ext4 root")?;
        let snap = fs.snap_device().ok_or("no snapshot store")?;
        if !protocol::can_start(snap.status().layer_count, lumen_snap::format::MAX_LAYERS) {
            return Err("requires at least 61 free layers".into());
        }
        if matches!(place, Place::Window(_)) {
            return Err("use serial or a virtual terminal".into());
        }
        let (sandbox, uid) = sandbox::agent_identity()?;
        let policy = NetPolicy::new(alloc::vec![net_peer(api)?]).map_err(|_| "invalid api peer")?;
        let ns = NetNs::new(u64::from(sandbox), Some(Arc::new(policy))).map_err(|_| "network namespace allocation")?;
        let s = Session::new(NEXT.fetch_add(1, Ordering::Relaxed), sandbox, uid, ns, place);
        sandbox::launch_agent(s.clone(), api, limits, task)?;
        Ok(s)
    })?;
    let _ = writeln!(ctx.out, "agent {number} started");
    Ok(())
}

fn start_with(
    place: Place,
    args: &[String],
    launch: impl FnOnce(Place, Peer, sandbox::AgentLimits, String) -> Result<Arc<Session>, String>,
) -> Result<u32, String> {
    let mut api = None;
    let mut memory: Option<u64> = None;
    let mut store = None;
    let mut i = 0;
    while args.get(i).is_some_and(|s| s != "--") {
        let value = args.get(i + 1).ok_or("missing option value")?;
        match args[i].as_str() {
            "--api" if api.is_none() => api = Some(Peer::parse(value).ok_or("expected exact IPv4:port")?),
            "--mem" => {
                if memory.is_some() {
                    return Err("repeated --mem".into());
                }
                memory = Some(sandbox::memory_limit(value).ok_or("invalid memory size")?);
            }
            "--store" => {
                if store.is_some() {
                    return Err("repeated --store".into());
                }
                store = Some(sandbox::store_limit(value)?);
            }
            _ => return Err("expected --api A:P [--mem SIZE] [--store SIZE] -- task".into()),
        }
        i += 2;
    }
    let api = api.ok_or("expected --api A:P [--mem SIZE] [--store SIZE] -- task")?;
    if args.len() <= i + 1 {
        return Err("missing task".into());
    }
    let limits = sandbox::AgentLimits {
        memory_pages: memory.unwrap_or(DEFAULT_MEMORY_PAGES),
        store_blocks: store.unwrap_or(DEFAULT_STORE_BLOCKS),
        store_is_default: store.is_none(),
    };
    let _start = START.lock();
    if CURRENT.lock().as_ref().is_some_and(|s| s.active.load(Ordering::Acquire)) {
        return Err("an agent is already active".into());
    }
    let s = launch(place, api, limits, args[i + 1..].join(" "))?;
    let number = s.number;
    let retired = CURRENT.lock().replace(s);
    drop(retired);
    Ok(number)
}

#[cfg(feature = "ktest")]
mod tests {
    use super::*;
    use crate::net::sock::UserIovec;
    use crate::{kassert, kassert_eq};
    use lumen_net::IpEndpoint;

    fn session() -> Arc<Session> {
        Session::new(1, 123, 100123, NetNs::initial(), Place::Anywhere)
    }
    fn session_with_ns(api: Peer) -> Result<Arc<Session>, &'static str> {
        let policy = NetPolicy::new(alloc::vec![net_peer(api)?]).map_err(|_| "api policy")?;
        let ns = NetNs::new(123, Some(Arc::new(policy))).map_err(|_| "net ns")?;
        Ok(Session::new(1, 123, 100123, ns, Place::Anywhere))
    }
    fn reply_with(control: &AgentControl, tid: u32, alive: impl Fn(u32) -> bool) -> Result<String, &'static str> {
        let mut bytes = [0; LINE_LIMIT];
        let n = control
            .read_with(
                tid,
                &mut RecvIo { iov: UserIovec::from_kernel_output(&mut bytes), flags: 0, nonblock: false },
                alive,
            )
            .map_err(|_| "reply read")?
            .bytes;
        String::from_utf8(bytes[..n].to_vec()).map_err(|_| "reply UTF8")
    }
    fn reply(control: &AgentControl, tid: u32) -> Result<String, &'static str> {
        reply_with(control, tid, |_| true)
    }
    const STEP: &[u8] = b"{\"op\":\"step\",\"tool\":\"write_file\",\"input_sha256\":\"0000000000000000000000000000000000000000000000000000000000000000\"}\n";

    struct ClearCurrent;
    impl Drop for ClearCurrent {
        fn drop(&mut self) {
            drop(CURRENT.lock().take());
        }
    }

    type GrantOut = Arc<crate::sync::SpinLock<Option<Result<String, &'static str>>>>;
    type AuditLog = Arc<SleepMutex<Vec<(SyncKind, String)>>>;

    fn spawn_grant(
        name: &'static str,
        s: &Arc<Session>,
        peer: Peer,
        records: Option<&AuditLog>,
    ) -> Result<(sched::JoinHandle, GrantOut), &'static str> {
        let out: GrantOut = Arc::new(crate::sync::SpinLock::new(None));
        let sw = s.clone();
        let ow = out.clone();
        let rw = records.cloned();
        let worker = sched::spawn(name, move || {
            let res = sw.grant_with(peer, |k, b| {
                if let Some(ref log) = rw {
                    log.lock().push((k, String::from(b)));
                }
                Ok(())
            });
            *ow.lock() = Some(res);
        })
        .map_err(|_| "grant worker")?;
        while !s.wait.has_blocked_waiter(worker.thread()) {
            if out.lock().is_some() {
                break;
            }
            sched::yield_now();
        }
        Ok((worker, out))
    }

    fn spawn_setsid_holder(
        parent_pid: u32,
        uid: u32,
        ready: Arc<AtomicBool>,
        stop: Arc<AtomicBool>,
        queue: Arc<WaitQueue>,
        woke_slot: Arc<crate::sync::SpinLock<Option<sched::Wake>>>,
    ) -> Result<(u32, sched::JoinHandle), &'static str> {
        let space = Arc::new(crate::mm::user_vm::AddressSpace::new_with_budget(None).map_err(|_| "address space")?);
        let (child_pid, handle) = process::oom_test_child(Arc::clone(&space), move || {
            let p = process::current_process();
            let sid = process::setsid().expect("child setsid");
            assert_ne!(sid, parent_pid);
            assert_eq!(sid, p.pid());
            let creds = lumen_cred::Creds::sandbox(uid, uid, 0).expect("sandbox creds");
            p.update_creds(|_| Ok((creds.clone(), ()))).expect("apply uid");
            ready.store(true, Ordering::Release);
            let wake = queue.wait_killable(None, || stop.load(Ordering::Acquire));
            *woke_slot.lock() = Some(wake);
        })?;
        space.drop_user();
        Ok((child_pid, handle))
    }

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
            // MSG_PEEK must be refused without consuming the reply.
            let mut peek_buf = [0; 64];
            let peek_res = c.read_with(
                1,
                &mut RecvIo { iov: UserIovec::from_kernel_output(&mut peek_buf), flags: MSG_PEEK, nonblock: false },
                |_| true,
            );
            kassert_eq!(peek_res.err(), Some(errno::EOPNOTSUPP));
            kassert_eq!(reply(&c, 1)?, "{\"ok\":true}\n");
            // Exact 4 KiB request succeeds.
            let mut exact = alloc::vec![b' '; LINE_LIMIT - STEP.len()];
            exact.extend_from_slice(STEP);
            c.write_with(1, &exact, |_| Ok("{\"ok\":true}\n".into())).map_err(|_| "exact")?;
            kassert_eq!(reply(&c, 1)?, "{\"ok\":true}\n");
            // Split writes totaling > 4 KiB (4000 + 200) must fail closed without dispatching.
            let c_split = AgentControl::new(session());
            let chunk1 = alloc::vec![b' '; 4000];
            let chunk2 = alloc::vec![b' '; 200];
            kassert_eq!(c_split.write_with(1, &chunk1, |_| panic!("split chunk1 dispatched")), Ok(4000));
            kassert_eq!(c_split.write_with(1, &chunk2, |_| panic!("split overlong dispatched")), Ok(200));
            kassert!(reply(&c_split, 1)?.contains("\"ok\":false"));
            kassert!(c_split.session.cancelled.load(Ordering::Acquire));
            // Single overlong write fails closed.
            exact.insert(0, b' ');
            c.write_with(1, &exact, |_| panic!("overlong dispatched")).map_err(|_| "overlong")?;
            kassert!(reply(&c, 1)?.contains("\"ok\":false"));
            kassert!(c.session.cancelled.load(Ordering::Acquire));
            // A dead owner mid-line must not wedge the channel for the next thread.
            let c_dead = AgentControl::new(session());
            kassert_eq!(c_dead.write_chunk(10, Some(&STEP[..5]), 5, |_| true, |_| panic!("dead partial")), Ok(5));
            // While owner 10 is alive mid-line, thread 11 is refused and owner 10 can still complete.
            kassert_eq!(
                c_dead.write_chunk(11, Some(STEP), STEP.len(), |_| true, |_| panic!("stole live partial")),
                Ok(STEP.len())
            );
            kassert!(reply(&c_dead, 11)?.contains("request busy"));
            kassert_eq!(
                c_dead.write_chunk(10, Some(&STEP[5..]), STEP.len() - 5, |_| true, |_| Ok("{\"ok\":true}\n".into())),
                Ok(STEP.len() - 5)
            );
            kassert_eq!(reply(&c_dead, 10)?, "{\"ok\":true}\n");
            // Once owner 10 dies mid-line, thread 11 prunes it and proceeds.
            kassert_eq!(c_dead.write_chunk(10, Some(&STEP[..5]), 5, |_| true, |_| panic!("dead partial 2")), Ok(5));
            kassert_eq!(
                c_dead.write_chunk(11, Some(STEP), STEP.len(), |tid| tid != 10, |_| Ok("{\"ok\":true}\n".into())),
                Ok(STEP.len())
            );
            kassert_eq!(reply_with(&c_dead, 11, |tid| tid != 10)?, "{\"ok\":true}\n");
            // A dead owner whose request is still in flight (busy, empty reply) must NOT be pruned.
            let c_inflight = AgentControl::new(session());
            let arrived = Arc::new(AtomicBool::new(false));
            let release = Arc::new(AtomicBool::new(false));
            let cw = c_inflight.clone();
            let aw = arrived.clone();
            let rw = release.clone();
            let worker = sched::spawn("agent-inflight", move || {
                cw.write_chunk(
                    10,
                    Some(STEP),
                    STEP.len(),
                    |_| true,
                    |_| {
                        aw.store(true, Ordering::Release);
                        while !rw.load(Ordering::Acquire) {
                            sched::yield_now();
                        }
                        Ok("{\"ok\":true}\n".into())
                    },
                )
                .expect("inflight write");
            })
            .map_err(|_| "inflight worker")?;
            while !arrived.load(Ordering::Acquire) {
                sched::yield_now();
            }
            let res = c_inflight.write_chunk(
                11,
                Some(STEP),
                STEP.len(),
                |tid| tid != 10,
                |_| panic!("pruned inflight busy owner"),
            );
            let busy_reply = reply_with(&c_inflight, 11, |tid| tid != 10);
            release.store(true, Ordering::Release);
            sched::join_bounded(worker)?;
            kassert_eq!(res, Ok(STEP.len()));
            kassert!(busy_reply?.contains("request busy"));
            kassert_eq!(reply(&c_inflight, 10)?, "{\"ok\":true}\n");
            // Overlong SockOps::send path (5000 bytes) fails closed via write_overlong.
            process::in_test_process(|_| {
                let c_send = AgentControl::new(session());
                let spans = [
                    crate::net::sock::UserSpan { base: process::KTEST_USER_VA, len: 2500 },
                    crate::net::sock::UserSpan { base: process::KTEST_USER_VA, len: 2500 },
                ];
                let mut io = SendIo {
                    iov: UserIovec::new(&spans),
                    to: None,
                    flags: 0,
                    nonblock: false,
                    named: false,
                    rights: Vec::new(),
                    creds: None,
                    under_pipe_lock: false,
                };
                kassert_eq!(c_send.send(&mut io), Ok(5000));
                kassert!(c_send.session.cancelled.load(Ordering::Acquire));
                let mut out = [0u8; 64];
                let mut rio = RecvIo { iov: UserIovec::from_kernel_output(&mut out), flags: 0, nonblock: false };
                let n = c_send.recv(&mut rio).map_err(|_| "overlong recv")?.bytes;
                let text = core::str::from_utf8(&out[..n]).map_err(|_| "overlong utf8")?;
                kassert!(text.contains("\"ok\":false"));
                Ok(())
            })??;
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
                    |k| {
                        kassert_eq!(k, 2);
                        // Earlier step mapping stays visible while step 2 is in flight.
                        kassert_eq!(c.session.steps.lock().count(), 1);
                        kassert_eq!(c.session.steps.lock().snapshot(1), Some(1));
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
            c.write_with(1, STEP, |r| c.session.handle(r)).map_err(|_| "retry")?;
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
            process::in_test_process(|_| {
                let tid = process::current_thread().tid();
                let other = tid.wrapping_add(1);
                let third = tid.wrapping_add(2);
                let c = AgentControl::new(session());
                let child = c.clone();
                let arrived = Arc::new(AtomicBool::new(false));
                let entered = arrived.clone();
                let release = Arc::new(AtomicBool::new(false));
                let go = release.clone();
                let worker = sched::spawn("agent-request", move || {
                    child
                        .write_with(other, STEP, |_| {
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
                // Before tid is rejected: nothing readable for tid.
                kassert_eq!(c.fionread(), Ok(0));
                kassert!(!c.poll(AccessMode::ReadWrite, None).0.contains(PollMask::IN));
                // tid gets a rejected reply, readable only for tid; a third writer gets EBUSY.
                let result = c.write_with(tid, STEP, |_| panic!("second dispatched"));
                let third_res = c.write_with(third, STEP, |_| panic!("third dispatched"));
                let rej_fionread = c.fionread();
                let rej_ready = c.poll(AccessMode::ReadWrite, None).0.contains(PollMask::IN);
                let denied = reply(&c, tid);
                let after_rej_fionread = c.fionread();
                let after_rej_ready = c.poll(AccessMode::ReadWrite, None).0.contains(PollMask::IN);
                // Another tid holding the rejected slot must not make `tid` readable.
                let other_rej = c.write_with(third, STEP, |_| panic!("third after drain dispatched"));
                let foreign_rej_fionread = c.fionread();
                let foreign_rej_ready = c.poll(AccessMode::ReadWrite, None).0.contains(PollMask::IN);
                let third_denied = reply(&c, third);
                let pending = c.state.lock().reply.is_empty();
                release.store(true, Ordering::Release);
                sched::join_bounded(worker)?;
                kassert_eq!(result, Ok(STEP.len()));
                kassert_eq!(third_res, Err(errno::EBUSY));
                kassert_eq!(rej_fionread, Ok(BUSY_REPLY.len()));
                kassert!(rej_ready);
                kassert!(denied?.contains("request busy"));
                kassert_eq!(after_rej_fionread, Ok(0));
                kassert!(!after_rej_ready);
                kassert_eq!(other_rej, Ok(STEP.len()));
                kassert_eq!(foreign_rej_fionread, Ok(0));
                kassert!(!foreign_rej_ready);
                kassert!(third_denied?.contains("request busy"));
                kassert!(pending);
                // `other`'s reply is ready, so `tid` (a different thread) must still see 0 / not-ready.
                kassert_eq!(c.fionread(), Ok(0));
                kassert!(!c.poll(AccessMode::ReadWrite, None).0.contains(PollMask::IN));
                kassert_eq!(reply(&c, other)?, "{\"ok\":true}\n");
                // When `tid` itself owns the reply, `fionread` returns its length and `poll` reports IN.
                let ok_reply = "{\"ok\":true}\n";
                c.write_with(tid, STEP, |_| Ok(String::from(ok_reply))).map_err(|_| "owner write")?;
                kassert_eq!(c.fionread(), Ok(ok_reply.len()));
                kassert!(c.poll(AccessMode::ReadWrite, None).0.contains(PollMask::IN));
                kassert_eq!(reply(&c, tid)?, ok_reply);
                kassert_eq!(c.fionread(), Ok(0));
                kassert!(!c.poll(AccessMode::ReadWrite, None).0.contains(PollMask::IN));
                Ok(())
            })?
        }
    );

    crate::ktest!(
        fn agent_grant_requires_repeated_peer_and_one_answer() {
            let s = session();
            let peer = Peer::parse("10.0.2.100:80").unwrap();
            *s.pending.lock() = Some(Pending { r: 2, peer, decision: Decision::Waiting });
            kassert!(s.answer(2, Peer::parse("10.0.2.100:81")).is_err());
            kassert_eq!(s.pending.lock().as_ref().map(|p| p.decision), Some(Decision::Waiting));
            kassert!(s.answer(1, Some(peer)).is_err());
            kassert_eq!(s.answer(2, Some(peer)), Ok(()));
            kassert_eq!(s.pending.lock().as_ref().map(|p| p.decision), Some(Decision::Allow));
            kassert!(s.answer(2, None).is_err());
            Ok(())
        }
    );

    crate::ktest!(
        fn agent_grant_allow_widens_and_keeps_peers_across_grants() {
            let api = Peer::parse("10.0.2.100:8443").unwrap();
            let peer1 = Peer::parse("10.0.2.100:80").unwrap();
            let peer2 = Peer::parse("10.0.2.100:443").unwrap();
            let ep = |p: Peer| IpEndpoint::new(IpAddress::Ipv4(p.address.into()), p.port);
            let s = session_with_ns(api)?;
            kassert!(s.ns.allows(ep(api), Protocol::Tcp, None));
            kassert!(!s.ns.allows(ep(peer1), Protocol::Tcp, None));
            kassert!(!s.ns.allows(ep(peer2), Protocol::Tcp, None));

            let records: AuditLog = Arc::new(SleepMutex::new(Vec::new()));
            let (w1, out1) = spawn_grant("ag-grant-1", &s, peer1, Some(&records))?;
            kassert_eq!(s.answer(1, Some(peer1)), Ok(()));
            sched::join_bounded(w1)?;
            kassert_eq!(out1.lock().take(), Some(Ok(String::from("{\"ok\":true,\"granted\":true}\n"))));
            kassert!(s.ns.allows(ep(api), Protocol::Tcp, None));
            kassert!(s.ns.allows(ep(peer1), Protocol::Tcp, None));
            kassert!(!s.ns.allows(ep(peer2), Protocol::Tcp, None));

            // A second grant in the same session must stay blocked until answered,
            // and keep both the API peer and the first granted peer.
            let (w2, out2) = spawn_grant("ag-grant-2", &s, peer2, Some(&records))?;
            kassert!(s.wait.has_blocked_waiter(w2.thread()));
            kassert!(out2.lock().is_none());
            kassert_eq!(s.answer(2, Some(peer2)), Ok(()));
            sched::join_bounded(w2)?;
            kassert_eq!(out2.lock().take(), Some(Ok(String::from("{\"ok\":true,\"granted\":true}\n"))));
            kassert!(s.ns.allows(ep(api), Protocol::Tcp, None));
            kassert!(s.ns.allows(ep(peer1), Protocol::Tcp, None));
            kassert!(s.ns.allows(ep(peer2), Protocol::Tcp, None));
            let kinds: Vec<SyncKind> = records.lock().iter().map(|(k, _)| *k).collect();
            kassert_eq!(
                kinds,
                alloc::vec![SyncKind::GrantRequest, SyncKind::Grant, SyncKind::GrantRequest, SyncKind::Grant]
            );
            Ok(())
        }
    );

    crate::ktest!(
        fn agent_grant_wait_interrupts_on_stop_exit_release_not_nonfatal() {
            let _guard = ClearCurrent;
            let api = Peer::parse("10.0.2.100:8443").unwrap();
            let peer = Peer::parse("10.0.2.100:80").unwrap();

            // 1) Non-fatal kick must not end the wait; `agent stop` ends it with
            //    Err("grant interrupted") and appends `deny` with reason interrupted.
            {
                let s = session_with_ns(api)?;
                *CURRENT.lock() = Some(s.clone());
                let records: AuditLog = Arc::new(SleepMutex::new(Vec::new()));
                let (worker, out) = spawn_grant("ag-grant-stop", &s, peer, Some(&records))?;
                worker.thread().set_sigpending();
                sched::kick(worker.thread());
                crate::time::sleep(5_000_000);
                kassert!(s.wait.has_blocked_waiter(worker.thread()));
                kassert!(out.lock().is_none());

                stop("1").map_err(|_| "stop 1")?;
                sched::join_bounded(worker)?;
                kassert_eq!(out.lock().take(), Some(Err("grant interrupted")));
                kassert!(s.answer(1, Some(peer)).is_err());
                let log = records.lock();
                kassert_eq!(log.len(), 2);
                kassert_eq!(log[0].0, SyncKind::GrantRequest);
                kassert_eq!(log[1].0, SyncKind::Deny);
                kassert!(log[1].1.contains("reason interrupted"));
            }

            // 2) `exited()` ends a blocked wait with Err.
            {
                let s = session_with_ns(api)?;
                let (worker, out) = spawn_grant("ag-grant-exit", &s, peer, None)?;
                s.exited();
                sched::join_bounded(worker)?;
                kassert_eq!(out.lock().take(), Some(Err("grant interrupted")));
            }

            // 3) `AgentControl::release()` ends a blocked wait with Err.
            {
                let s = session_with_ns(api)?;
                let ctrl = AgentControl::new(s.clone());
                let (worker, out) = spawn_grant("ag-grant-rel", &s, peer, None)?;
                ctrl.release();
                sched::join_bounded(worker)?;
                kassert_eq!(out.lock().take(), Some(Err("grant interrupted")));
            }
            Ok(())
        }
    );

    crate::ktest!(
        fn agent_setsid_descendant_is_killed_by_stop_and_exit() {
            let _guard = ClearCurrent;
            process::in_test_process(|parent_pid| {
                let (sandbox_id, uid) = sandbox::agent_identity().map_err(|_| "identity")?;
                let api = Peer::parse("10.0.2.100:8443").unwrap();

                // 1) A child that genuinely called `setsid()` carrying the agent's
                //    sandbox UID must be killed by `agent stop`, and while it lives
                //    an earlier-UID launch check must refuse a new agent.
                sandbox::check_and_record_agent_uid_for_test(uid, true).map_err(|_| "record earlier uid")?;
                let ready = Arc::new(AtomicBool::new(false));
                let fallback_stop = Arc::new(AtomicBool::new(false));
                let queue = Arc::new(WaitQueue::new());
                let woke = Arc::new(crate::sync::SpinLock::new(None));
                let (child_pid, child) = spawn_setsid_holder(
                    parent_pid,
                    uid,
                    ready.clone(),
                    fallback_stop.clone(),
                    queue.clone(),
                    woke.clone(),
                )?;
                while !ready.load(Ordering::Acquire) {
                    sched::yield_now();
                }
                let check = (|| {
                    kassert!(sandbox::uid_in_use(uid));
                    let (_, next_uid) = sandbox::agent_identity().map_err(|_| "next identity")?;
                    // A brand-new agent UID must be refused while the earlier agent's descendant lives.
                    kassert_eq!(
                        sandbox::check_and_record_agent_uid_for_test(next_uid, false),
                        Err(String::from("an earlier agent process is still alive"))
                    );
                    let s = Session::new(1, sandbox_id, uid, NetNs::initial(), Place::Anywhere);
                    *CURRENT.lock() = Some(s.clone());
                    stop("1").map_err(|_| "stop")?;
                    kassert!(!sandbox::uid_in_use(uid));
                    // Once the descendant is gone, a new agent can start.
                    kassert!(sandbox::check_and_record_agent_uid_for_test(next_uid, false).is_ok());
                    let args: Vec<String> =
                        ["--api", "10.0.2.100:8443", "--", "task"].into_iter().map(String::from).collect();
                    let num = start_with(Place::Anywhere, &args, |place, api_peer, _, _| {
                        if api_peer != api {
                            return Err(String::from("api mismatch"));
                        }
                        Ok(Session::new(2, sandbox_id + 1, next_uid, NetNs::initial(), place))
                    })
                    .map_err(|_| "restart after stop")?;
                    kassert_eq!(num, 2);
                    Ok(())
                })();
                fallback_stop.store(true, Ordering::Release);
                queue.wake_all();
                let _ = process::ktest_reap(child_pid, child)?;
                check?;
                kassert_eq!(woke.lock().take(), Some(sched::Wake::Interrupted));

                // 2) `exited()` kills a setsid descendant too.
                let ready2 = Arc::new(AtomicBool::new(false));
                let fallback2 = Arc::new(AtomicBool::new(false));
                let queue2 = Arc::new(WaitQueue::new());
                let woke2 = Arc::new(crate::sync::SpinLock::new(None));
                let (child2_pid, child2) = spawn_setsid_holder(
                    parent_pid,
                    uid,
                    ready2.clone(),
                    fallback2.clone(),
                    queue2.clone(),
                    woke2.clone(),
                )?;
                while !ready2.load(Ordering::Acquire) {
                    sched::yield_now();
                }
                let check2 = (|| {
                    kassert!(sandbox::uid_in_use(uid));
                    let s = Session::new(3, sandbox_id, uid, NetNs::initial(), Place::Anywhere);
                    s.exited();
                    kassert!(!sandbox::uid_in_use(uid));
                    kassert!(!s.active.load(Ordering::Acquire));
                    Ok(())
                })();
                fallback2.store(true, Ordering::Release);
                queue2.wake_all();
                let _ = process::ktest_reap(child2_pid, child2)?;
                check2?;
                kassert_eq!(woke2.lock().take(), Some(sched::Wake::Interrupted));
                Ok(())
            })?
        }
    );

    crate::ktest!(
        fn agent_store_option_reaches_launch_and_rejects_bad_values() {
            let _guard = ClearCurrent;
            for (options, expected) in [
                (alloc::vec!["--store", "0"], "invalid store size (bytes or K, M, G)"),
                (alloc::vec!["--mem", "4K", "--mem", "8K"], "repeated --mem"),
                (alloc::vec!["--store", "4K", "--store", "8K"], "repeated --store"),
            ] {
                let args: Vec<String> = ["--api", "10.0.2.100:8443"]
                    .into_iter()
                    .chain(options)
                    .chain(["--", "task"])
                    .map(String::from)
                    .collect();
                kassert_eq!(
                    start_with(Place::Anywhere, &args, |_, _, _, _| panic!("bad option launched")),
                    Err(String::from(expected))
                );
            }
            for (options, expected, is_default) in
                [(alloc::vec![], 16384, true), (alloc::vec!["--store", "4K"], 1, false)]
            {
                let args: Vec<String> = ["--api", "10.0.2.100:8443", "--mem", "32M"]
                    .into_iter()
                    .chain(options)
                    .chain(["--", "task"])
                    .map(String::from)
                    .collect();
                let mut observed = None;
                let launched = session();
                let held = launched.clone();
                kassert_eq!(
                    start_with(Place::Anywhere, &args, |_, _, limits, task| {
                        observed = Some((limits.memory_pages, limits.store_blocks, limits.store_is_default, task));
                        Ok(launched)
                    }),
                    Ok(1)
                );
                kassert_eq!(observed, Some((8192, expected, is_default, String::from("task"))));
                held.exited();
            }
            for (options, pool, expected, notice) in [
                (alloc::vec![], Some(32768), Some(16384), None),
                (alloc::vec!["--store", "4K"], Some(32768), Some(1), None),
                (
                    alloc::vec!["--store", "4G"],
                    Some(32),
                    Some(32),
                    Some("agent 1: store quota clamped from 1048576 to 32 blocks"),
                ),
                (
                    alloc::vec![],
                    Some(32),
                    Some(32),
                    Some("agent 1: default store quota clamped from 16384 to 32 blocks"),
                ),
                // Only the install probe can reach this; real agent start requires a store.
                (alloc::vec![], None, None, Some("agent 1: no snapshot store attached; --store is inert")),
            ] {
                let probe = sandbox::StoreLaunchProbe::new(pool);
                let args: Vec<String> = ["--api", "10.0.2.100:8443"]
                    .into_iter()
                    .chain(options)
                    .chain(["--", "task"])
                    .map(String::from)
                    .collect();
                let launched = session();
                start_with(Place::Anywhere, &args, |_, peer, limits, task| {
                    sandbox::launch_agent(launched.clone(), peer, limits, task)?;
                    Ok(launched)
                })
                .map_err(|_| "launch probe")?;
                kassert_eq!(probe.observed(), Some(expected));
                kassert_eq!(probe.take_notice().as_deref(), notice);
            }
            Ok(())
        }
    );

    crate::ktest!(
        fn agent_one_active_session_at_a_time() {
            let _guard = ClearCurrent;
            let args: Vec<String> = ["--api", "10.0.2.100:8443", "--", "task"].into_iter().map(String::from).collect();
            let s1 = Session::new(10, 500, 100500, NetNs::initial(), Place::Anywhere);
            let s1_ref = s1.clone();
            let first = start_with(Place::Anywhere, &args, |_, _, _, _| Ok(s1));
            kassert_eq!(first, Ok(10));
            // A second start while active must be refused with its text.
            let second = start_with(Place::Anywhere, &args, |_, _, _, _| panic!("launched second active agent"));
            kassert_eq!(second, Err(String::from("an agent is already active")));
            // After exit, a new start succeeds.
            s1_ref.exited();
            let s2 = Session::new(11, 501, 100501, NetNs::initial(), Place::Anywhere);
            let third = start_with(Place::Anywhere, &args, |_, _, _, _| Ok(s2));
            kassert_eq!(third, Ok(11));
            // While active again, refused; after `agent stop`, a new start succeeds.
            let fourth = start_with(Place::Anywhere, &args, |_, _, _, _| panic!("launched while s2 active"));
            kassert_eq!(fourth, Err(String::from("an agent is already active")));
            stop("11").map_err(|_| "stop 11")?;
            let s3 = Session::new(12, 502, 100502, NetNs::initial(), Place::Anywhere);
            let fifth = start_with(Place::Anywhere, &args, |_, _, _, _| Ok(s3));
            kassert_eq!(fifth, Ok(12));
            Ok(())
        }
    );

    crate::ktest!(
        fn agent_active_clears_after_started_done_or_exit() {
            let _guard = ClearCurrent;
            let args: Vec<String> = ["--api", "10.0.2.100:8443", "--", "task"].into_iter().map(String::from).collect();

            // Clean `done` prefixes `end_turn ` so an agent cannot forge `exited`.
            let s_done = session();
            let mut recorded: Option<(SyncKind, String)> = None;
            kassert_eq!(
                s_done.done_with("exited", |k, b| {
                    recorded = Some((k, String::from(b)));
                    Ok(())
                }),
                Ok(String::from("{\"ok\":true}\n"))
            );
            kassert_eq!(recorded, Some((SyncKind::SessionEnd, String::from("end_turn exited"))));
            kassert_eq!(s_done.done_with("again", |_, _| Ok(())), Err("session ended"));

            // Started session finishing via `Done`: second `Done` answered "session ended",
            // `exited()` clears `active`, `stop` reports not running, and `start_with` succeeds.
            let s1 = Session::new(20, 600, 100600, NetNs::initial(), Place::Anywhere);
            let s1_ref = s1.clone();
            kassert_eq!(start_with(Place::Anywhere, &args, |_, _, _, _| Ok(s1)), Ok(20));
            s1_ref.started_logged.store(true, Ordering::Release);
            let _ = s1_ref.handle(Request::Done(String::from("end_turn")));
            kassert_eq!(s1_ref.handle(Request::Done(String::from("again"))), Err("session ended"));
            s1_ref.exited();
            kassert!(!s1_ref.active.load(Ordering::Acquire));
            kassert_eq!(stop("20"), Err(String::from("agent 20 is not running")));
            let s2 = Session::new(21, 601, 100601, NetNs::initial(), Place::Anywhere);
            let s2_ref = s2.clone();
            kassert_eq!(start_with(Place::Anywhere, &args, |_, _, _, _| Ok(s2)), Ok(21));

            // Started session exiting without `Done`: `exited()` clears `active` and `start_with` succeeds.
            s2_ref.started_logged.store(true, Ordering::Release);
            s2_ref.exited();
            kassert!(!s2_ref.active.load(Ordering::Acquire));
            kassert_eq!(stop("21"), Err(String::from("agent 21 is not running")));
            let s3 = Session::new(22, 602, 100602, NetNs::initial(), Place::Anywhere);
            kassert_eq!(start_with(Place::Anywhere, &args, |_, _, _, _| Ok(s3)), Ok(22));

            // Wrong-arity `stop`/`allow`/`deny` print their own usage.
            let vec_of = |items: &[&str]| items.iter().map(|s| String::from(*s)).collect::<Vec<_>>();
            kassert_eq!(command_no_ctx(&vec_of(&["stop"])), Some(Err(String::from("expected agent stop N"))));
            kassert_eq!(command_no_ctx(&vec_of(&["stop", "1", "2"])), Some(Err(String::from("expected agent stop N"))));
            kassert_eq!(
                command_no_ctx(&vec_of(&["allow"])),
                Some(Err(String::from("expected agent allow N.R A:P | agent deny N.R")))
            );
            kassert_eq!(
                command_no_ctx(&vec_of(&["allow", "1.1", "10.0.2.100:80", "extra"])),
                Some(Err(String::from("expected agent allow N.R A:P | agent deny N.R")))
            );
            kassert_eq!(
                command_no_ctx(&vec_of(&["deny"])),
                Some(Err(String::from("expected agent allow N.R A:P | agent deny N.R")))
            );
            kassert_eq!(
                command_no_ctx(&vec_of(&["deny", "1.1", "a", "b"])),
                Some(Err(String::from("expected agent allow N.R A:P | agent deny N.R")))
            );
            Ok(())
        }
    );
}
