//! Bounded in-kernel Wayland bridge (M12 W2, #696).
//! Each connection owns its protocol state and windows on one kernel thread.

mod client;
mod seat;

use crate::{
    desktop::Desktop,
    net::sock::{ShutdownHow, SockKind, SockOps},
    sched::JoinHandle,
    sync::SleepMutex,
};
use alloc::{format, string::String, sync::Arc, vec::Vec};
use core::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use lumen_sockabi::{OptVal, SockAddr, SockOpt, UnixName};

const USAGE: &str = "usage: wayland start|stop|status";
const PATH: &str = "/tmp/wayland-0";
enum Server {
    Stopped,
    Running(Running),
    Stopping,
}
static SERVER: SleepMutex<Server> = SleepMutex::new(Server::Stopped);
const STARTING: u8 = 1;
const STOPPING: u8 = 2;
static CHANGING: AtomicU8 = AtomicU8::new(0);
static REFUSAL_WARNING: AtomicU64 = AtomicU64::new(u64::MAX);

static BACKLOG_WARNING: AtomicU64 = AtomicU64::new(u64::MAX);
static ACCEPT_WARNING: AtomicU64 = AtomicU64::new(u64::MAX);
static ERROR_WARNING: AtomicU64 = AtomicU64::new(u64::MAX);

#[derive(Default)]
struct Counters {
    objects: AtomicUsize,
    windows: AtomicUsize,
    memory: AtomicUsize,
    commits: AtomicU64,
    frames: AtomicU64,
}
struct Slot {
    pid: i32,
    uid: u32,
    socket: Arc<dyn SockOps>,
    counters: Arc<Counters>,
    thread: Option<JoinHandle>,
    wait: Option<Arc<crate::desktop::WaitSignal>>,
}
struct Hub {
    /// Leaf: no socket/file operations, thread joins or descriptor drops under it.
    clients: SleepMutex<Vec<Slot>>,
    stop: AtomicBool,
    desktop: Desktop,
    /// Shared sealed keymap memfd, created at `wayland start` before any client runs.
    keymap: seat::SharedKeymap,
    #[cfg(feature = "ktest")]
    skip_client_shutdown: AtomicBool,
    #[cfg(feature = "ktest")]
    accept_uid: Option<u32>,
}
struct Running {
    hub: Arc<Hub>,
    listener: Arc<dyn SockOps>,
    accept: Option<JoinHandle>,
}

impl Hub {
    fn try_new_with_layout(desktop: Desktop, layout: &'static str) -> Result<Arc<Self>, String> {
        let keymap = seat::SharedKeymap::for_layout(layout)?;
        Ok(Arc::new(Self {
            clients: SleepMutex::new(Vec::with_capacity(8)),
            stop: AtomicBool::new(false),
            desktop,
            keymap,
            #[cfg(feature = "ktest")]
            skip_client_shutdown: AtomicBool::new(false),
            #[cfg(feature = "ktest")]
            accept_uid: None,
        }))
    }

    fn try_new(desktop: Desktop) -> Result<Arc<Self>, String> {
        Self::try_new_with_layout(desktop, crate::keyboard::layout_name())
    }

    #[cfg(feature = "ktest")]
    fn new(desktop: Desktop) -> Arc<Self> {
        Self::try_new(desktop).expect("shared Wayland keymap for boot layout")
    }

    #[cfg(feature = "ktest")]
    fn new_with_layout(desktop: Desktop, layout: &'static str) -> Arc<Self> {
        Self::try_new_with_layout(desktop, layout).expect("shared Wayland keymap for test layout")
    }

    fn reap(&self) {
        let mut dead = Vec::with_capacity(8);
        {
            let mut slots = self.clients.lock();
            let mut i = 0;
            while i < slots.len() {
                if slots[i].thread.as_ref().is_some_and(JoinHandle::is_finished) {
                    dead.push(slots.swap_remove(i));
                } else {
                    i += 1;
                }
            }
        }
        for slot in dead {
            if let Some(t) = slot.thread {
                t.join();
            }
        }
    }

    fn reserve(
        &self,
        pid: i32,
        uid: u32,
        socket: Arc<dyn SockOps>,
        counters: Arc<Counters>,
    ) -> Result<(), &'static str> {
        let mut slots = self.clients.lock();
        let why = if self.stop.load(Ordering::Acquire) {
            Some("stopped")
        } else if slots.len() >= 8 {
            Some("eight clients already connected")
        } else if slots.iter().filter(|s| s.uid == uid).count() >= 4 {
            Some("four clients for this uid")
        } else {
            None
        };
        if let Some(why) = why {
            drop(slots);
            return Err(why);
        }
        slots.push(Slot { pid, uid, socket, counters, thread: None, wait: None });
        Ok(())
    }

    /// Reserve both surfaces, plus a window slot when old is None.
    /// Callers must refund reservations when allocation or resize fails.
    fn charge(&self, uid: u32, counters: &Counters, old: Option<usize>, bytes: usize) -> Result<(), &'static str> {
        let slots = self.clients.lock();
        let (mut total_w, mut uid_w, mut total, mut user) = (0, 0, 0, 0);
        for slot in slots.iter() {
            let windows = slot.counters.windows.load(Ordering::Acquire);
            let bytes = slot.counters.memory.load(Ordering::Acquire);
            total_w += windows;
            total += bytes;
            if slot.uid == uid {
                uid_w += windows;
                user += bytes;
            }
        }
        if old.is_none() && (counters.windows.load(Ordering::Acquire) >= 4 || uid_w >= 8 || total_w >= 16) {
            return Err("too many Wayland windows");
        }
        let previous = old.unwrap_or(0);
        if total.saturating_sub(previous).saturating_add(bytes) > 64 * 1024 * 1024
            || user.saturating_sub(previous).saturating_add(bytes) > 32 * 1024 * 1024
        {
            return Err("Wayland surface memory limit");
        }
        if old.is_none() {
            counters.windows.fetch_add(1, Ordering::AcqRel);
        }
        if bytes >= previous {
            counters.memory.fetch_add(bytes - previous, Ordering::AcqRel);
        } else {
            counters.memory.fetch_sub(previous - bytes, Ordering::AcqRel);
        }
        Ok(())
    }
}

fn warn_once(limiter: &AtomicU64, message: impl core::fmt::Display) {
    let now = crate::time::now_ns();
    let before = limiter.load(Ordering::Acquire);
    if (before == u64::MAX || now.saturating_sub(before) >= 1_000_000_000)
        && limiter.compare_exchange(before, now, Ordering::AcqRel, Ordering::Acquire).is_ok()
    {
        log::warn!(target: "wayland", "{message}");
    }
}

fn close(socket: &dyn SockOps) {
    let _ = socket.shutdown(ShutdownHow::Both);
    socket.release();
}

fn accept_loop(hub: Arc<Hub>, listener: Arc<dyn SockOps>) {
    while !hub.stop.load(Ordering::Acquire) {
        let (socket, _) = match listener.accept(false) {
            Ok(accepted) => accepted,
            Err(e) if hub.stop.load(Ordering::Acquire) || e == crate::linux::errno::EINVAL => break,
            Err(e) => {
                warn_once(&ACCEPT_WARNING, format_args!("accept: errno {e}"));
                crate::sched::yield_now();
                continue;
            }
        };
        if hub.stop.load(Ordering::Acquire) {
            close(&*socket);
            break;
        }
        hub.reap();
        let Ok(OptVal::Ucred(cred)) = socket.get_opt(SockOpt::PeerCred) else {
            warn_once(&REFUSAL_WARNING, format_args!("refusing client pid 0: SO_PEERCRED failed"));
            close(&*socket);
            continue;
        };
        #[cfg(feature = "ktest")]
        let cred = lumen_sockabi::Ucred { uid: hub.accept_uid.unwrap_or(cred.uid), ..cred };
        let counters = Arc::new(Counters::default());
        if let Err(why) = hub.reserve(cred.pid, cred.uid, socket.clone(), counters.clone()) {
            warn_once(&REFUSAL_WARNING, format_args!("refusing client pid {}: {why}", cred.pid));
            close(&*socket);
            continue;
        }
        let generation = hub.desktop.key_generation();
        let h = hub.clone();
        let s = socket.clone();
        let c = counters.clone();
        let name = lumen_trace::ThreadName::new(&format!("wayland-{}", cred.pid));
        let spawned = crate::sched::spawn(name, move || client::run(h, s, c, cred.pid, cred.uid, generation));
        match spawned {
            Ok(thread) => {
                let mut slots = hub.clients.lock();
                if let Some(slot) = slots.iter_mut().find(|s| Arc::ptr_eq(&s.counters, &counters)) {
                    slot.thread = Some(thread);
                }
            }
            Err(e) => {
                warn_once(&REFUSAL_WARNING, format_args!("refusing client pid {}: spawn: {e}", cred.pid));
                let removed = {
                    let mut slots = hub.clients.lock();
                    slots.iter().position(|s| Arc::ptr_eq(&s.counters, &counters)).map(|i| slots.swap_remove(i))
                };
                drop(removed);
                close(&*socket);
            }
        }
    }
}

fn start() -> Result<(), String> {
    if !matches!(*SERVER.lock(), Server::Stopped) {
        return Err(String::from("already running"));
    }
    if Desktop::LIVE.screen_size().is_none() {
        return Err(String::from("needs the desktop (desktop)"));
    }
    if let Ok(inode) = crate::vfs::resolve_path_from_root(PATH) {
        let uid = inode.stat().map(|m| m.uid).unwrap_or(0);
        return Err(format!("{PATH} exists (uid {uid})"));
    }
    let listener = crate::net::unix::create_socket(SockKind::Stream, 0).map_err(|e| format!("socket: errno {e}"))?;
    let addr = SockAddr::Unix(UnixName::path(PATH.as_bytes()).map_err(|_| String::from("socket path"))?);
    if let Err(e) = listener.bind(&addr) {
        close(&*listener);
        return Err(format!("bind: errno {e}"));
    }
    if let Err(e) = crate::vfs::resolve_path_from_root(PATH).and_then(|i| i.set_mode(0o666)) {
        close(&*listener);
        unlink();
        return Err(format!("chmod: errno {}", e.to_errno()));
    }
    if let Err(e) = listener.listen(8) {
        close(&*listener);
        unlink();
        return Err(format!("listen: errno {e}"));
    }
    let hub = match Hub::try_new(Desktop::LIVE) {
        Ok(hub) => hub,
        Err(e) => {
            close(&*listener);
            unlink();
            return Err(e);
        }
    };
    let h = hub.clone();
    let s = listener.clone();
    let accept = match crate::sched::spawn("wayland-accept", move || accept_loop(h, s)) {
        Ok(t) => t,
        Err(e) => {
            close(&*listener);
            unlink();
            return Err(format!("accept thread: {e}"));
        }
    };
    *SERVER.lock() = Server::Running(Running { hub, listener, accept: Some(accept) });
    log::info!(target: "wayland", "listening on {PATH}");
    Ok(())
}

fn unlink() {
    let (root, cwd) = crate::linux::process::current_fs_paths();
    let start = lumen_vfs::resolve::LookupStart::Path { root: &root, start: &cwd };
    let _ = lumen_vfs::unlink_at(crate::vfs::tables(), start, PATH.as_bytes(), false);
}

fn stop_running(mut running: Running) {
    running.hub.stop.store(true, Ordering::Release);
    let _ = running.listener.shutdown(ShutdownHow::Both);
    if let Some(t) = running.accept.take() {
        t.join();
    }
    let mut clients = Vec::with_capacity(8);
    clients.extend(running.hub.clients.lock().iter().map(|s| (s.socket.clone(), s.wait.clone())));
    for (socket, wait) in &clients {
        if let Some(wait) = wait {
            wait.fire();
        }
        #[cfg(feature = "ktest")]
        if running.hub.skip_client_shutdown.load(Ordering::Acquire) {
            continue;
        }
        let _ = socket.shutdown(ShutdownHow::Both);
    }
    let mut threads = Vec::with_capacity(8);
    threads.extend(running.hub.clients.lock().iter_mut().filter_map(|s| s.thread.take()));
    for t in threads {
        t.join();
    }
    let slots = core::mem::take(&mut *running.hub.clients.lock());
    drop(slots);
    running.listener.release();
}

pub fn command(ctx: &mut crate::shell::Ctx<'_>, args: &[String]) {
    if args.len() != 1 {
        return ctx.fail(USAGE);
    }
    if args[0] == "status" {
        let (hub, stopping) = match &*SERVER.lock() {
            Server::Running(r) => (Some(r.hub.clone()), false),
            Server::Stopping => (None, true),
            Server::Stopped => (None, false),
        };
        if let Some(hub) = hub {
            hub.reap();
            let mut rows = Vec::with_capacity(8);
            rows.extend(hub.clients.lock().iter().map(|s| {
                (
                    s.pid,
                    s.uid,
                    s.counters.objects.load(Ordering::Acquire),
                    s.counters.windows.load(Ordering::Acquire),
                    s.counters.commits.load(Ordering::Acquire),
                    s.counters.frames.load(Ordering::Acquire),
                )
            }));
            let _ = writeln!(ctx.out, "wayland: {PATH}\npid uid objects windows commits frames");
            for (p, u, o, w, c, f) in rows {
                let _ = writeln!(ctx.out, "{p} {u} {o} {w} {c} {f}");
            }
        } else {
            let state = if stopping { "stopping" } else { "stopped" };
            let _ = writeln!(ctx.out, "wayland: {state}");
        }
        return;
    }
    if !matches!(args[0].as_str(), "start" | "stop") {
        return ctx.fail(USAGE);
    }
    let change = if args[0] == "stop" { STOPPING } else { STARTING };
    if let Err(active) = CHANGING.compare_exchange(0, change, Ordering::AcqRel, Ordering::Acquire) {
        return ctx.fail(if active == STOPPING { "wayland: stopping" } else { "wayland: starting" });
    }
    if args[0] == "start" {
        if let Err(e) = start() {
            ctx.fail(format_args!("wayland: {e}"));
        }
    } else {
        let running = {
            let mut server = SERVER.lock();
            match core::mem::replace(&mut *server, Server::Stopping) {
                Server::Running(r) => Some(r),
                _ => None,
            }
        };
        if let Some(r) = running {
            stop_running(r);
            unlink();
            *SERVER.lock() = Server::Stopped;
            log::info!(target: "wayland", "stopped");
        } else {
            *SERVER.lock() = Server::Stopped;
            let _ = writeln!(ctx.out, "wayland: stopped");
        }
    }
    CHANGING.store(0, Ordering::Release);
}
