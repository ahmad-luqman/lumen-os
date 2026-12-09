//! A connection's protocol objects, copied shm pixels and present callbacks.
use super::{Counters, Hub};
use crate::{
    desktop::{Focus, WaitSet, WindowEvent, WindowHandle},
    linux::errno,
    net::sock::{InFlightFile, RecvIo, SendIo, SockOps, UserIovec},
};
use alloc::{
    boxed::Box,
    collections::{BTreeMap, VecDeque},
    format,
    rc::Rc,
    string::{String, ToString},
    sync::Arc,
    vec,
    vec::Vec,
};
use core::sync::atomic::{AtomicUsize, Ordering};
use lumen_vfs::{AccessMode, InodeType};
use lumen_wayland::{
    Argument as A, Decoder, EncodeError, Encoder, Message, ProtocolError, Serial, WireError,
    damage::{Rect, Region},
    protocol::Interface,
    shm::BufferLayout,
    tables as t, transform,
};

#[path = "data_device.rs"]
mod data_device;
#[path = "decoration.rs"]
mod decoration;
#[path = "subsurface.rs"]
mod subsurface;

pub(super) type Result<T> = core::result::Result<T, Fault>;
#[derive(Debug)]
pub(super) enum Fault {
    Wire(WireError),
    Protocol(ProtocolError),
    Encode(EncodeError),
    Closed(&'static str),
    Socket(u32),
}
impl From<WireError> for Fault {
    fn from(e: WireError) -> Self {
        Self::Wire(e)
    }
}
impl From<EncodeError> for Fault {
    fn from(e: EncodeError) -> Self {
        Self::Encode(e)
    }
}
impl From<lumen_wayland::MapError> for Fault {
    fn from(e: lumen_wayland::MapError) -> Self {
        Self::Wire(e.into())
    }
}
impl From<ProtocolError> for Fault {
    fn from(e: ProtocolError) -> Self {
        Self::Protocol(e)
    }
}

pub(super) fn error(interface: &'static str, object_id: u32, code: u32, message: impl Into<String>) -> Fault {
    Fault::Protocol(ProtocolError { interface, object_id, code, message: message.into() })
}
pub(super) fn memory(why: impl Into<String>) -> Fault {
    error("wl_display", 1, t::WlDisplayError::NoMemory as u32, why)
}
pub(super) fn string(s: &str) -> A<()> {
    A::String(Some(s.as_bytes().to_vec()))
}
fn no_fd_args(args: Vec<A<()>>) -> Vec<A<InFlightFile>> {
    args.into_iter()
        .map(|a| match a {
            A::Int(v) => A::Int(v),
            A::Uint(v) => A::Uint(v),
            A::Fixed(v) => A::Fixed(v),
            A::String(v) => A::String(v),
            A::Object(v) => A::Object(v),
            A::NewId(v) => A::NewId(v),
            A::Array(v) => A::Array(v),
            A::Fd(()) | A::TakenFd => unreachable!("use event_fd for descriptor-bearing events"),
        })
        .collect()
}

/// One charged descriptor, shared by pools, buffers and attachments through Rc.
/// It stays in `held` until the last reference drops.
pub(super) struct Received {
    file: Option<InFlightFile>,
    held: Arc<AtomicUsize>,
}
impl Drop for Received {
    fn drop(&mut self) {
        self.held.fetch_sub(1, Ordering::AcqRel);
    }
}
pub(super) struct Pool {
    file: Rc<Received>,
    size: u64,
}
pub(super) struct Buffer {
    file: Rc<Received>,
    layout: BufferLayout,
}
#[derive(Clone)]
struct Attached {
    id: u32,
    buffer: Rc<Buffer>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
struct CopyKey {
    geometry: Rect,
    scale: i32,
    transform: t::WlOutputTransform,
    buffer_size: (i32, i32),
}
pub(super) struct Mapped {
    pub(super) handle: WindowHandle,
    /// Copy inputs the window's pixels are valid for; None requires a full copy on attach.
    copy_key: Option<CopyKey>,
    /// Clipped window-geometry origin in surface-local coordinates at the latest commit.
    geometry_origin: (i32, i32),
    bytes: usize,
    counters: Arc<Counters>,
}
impl Drop for Mapped {
    fn drop(&mut self) {
        self.counters.windows.fetch_sub(1, Ordering::AcqRel);
        self.counters.memory.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

pub(super) struct Surface {
    pub(super) xdg: Option<u32>,
    top: Option<u32>,
    decoration: Option<u32>,
    pub(super) sub_role: bool,
    sub: Option<subsurface::Subsurface>,
    tree: subsurface::Tree,
    copy: Option<subsurface::Copy>,
    popup: Option<u32>,
    pub(super) cursor: bool,
    title: String,
    app_id: String,
    pub(super) node: lumen_ui::NodeId,
    pub(super) mapped: Option<Mapped>,
    /// None: no attach; Some(None): an explicit null attach since the last commit.
    pending_attach: Option<Option<Attached>>,
    /// Retained size/layout only after release; pixels are read only on a new attach.
    current: Option<Attached>,
    damage: Region,
    buffer_damage: Region,
    scale: i32,
    transform: t::WlOutputTransform,
    geometry: Option<Rect>,
    configured: bool,
    acked: bool,
    configure_pending: bool,
    pub(super) focused: bool,
    callbacks: Vec<u32>,
    ready_callbacks: Vec<u32>,
    /// Frame callbacks paired with the commit sequence they await.
    waiting: Vec<(u32, u64)>,
    /// Cursor-surface callbacks paired with `(callback, target_surface_id, target_window_id, commit_seq)`.
    cursor_waiting: Vec<(u32, u32, u32, u64)>,
    /// Unmap generation: older configure serials remain ackable but cannot enable this map.
    map_epoch: u64,
    commits: u64,
    frames: u64,
}
impl Surface {
    fn new() -> Self {
        Self {
            xdg: None,
            top: None,
            decoration: None,
            sub_role: false,
            sub: None,
            tree: subsurface::Tree::default(),
            copy: None,
            popup: None,
            cursor: false,
            title: String::new(),
            app_id: String::new(),
            node: lumen_ui::NodeId::fresh(),
            mapped: None,
            pending_attach: None,
            current: None,
            damage: Region::new((i32::MAX, i32::MAX)),
            buffer_damage: Region::new((i32::MAX, i32::MAX)),
            scale: 1,
            transform: t::WlOutputTransform::Normal,
            geometry: None,
            configured: false,
            acked: false,
            configure_pending: false,
            focused: false,
            callbacks: Vec::new(),
            ready_callbacks: Vec::new(),
            waiting: Vec::new(),
            cursor_waiting: Vec::new(),
            map_epoch: 0,
            commits: 0,
            frames: 0,
        }
    }
    fn title(&self) -> &str {
        if !self.title.is_empty() {
            &self.title
        } else if !self.app_id.is_empty() {
            &self.app_id
        } else {
            "wayland"
        }
    }
    fn publish(&mut self, pid: i32) {
        if let Some(m) = &mut self.mapped {
            let bounds = m.handle.surface_mut().bounds();
            let value =
                format!("pid={pid} size={}x{} commits={} frames={}", bounds.w(), bounds.h(), self.commits, self.frames);
            let name = if self.app_id.is_empty() { "surface" } else { &self.app_id };
            let node = lumen_ui::AutomationNode::surface(self.node, name, &value, bounds, self.focused);
            m.handle.publish(vec![self.node], vec![(1, node)]);
        }
    }
}
pub(super) enum State {
    Pool(Pool),
    Buffer(Rc<Buffer>),
    Surface(Box<Surface>),
    Xdg(u32),
    Top(u32),
    Popup(u32),
    Decoration(u32),
    Subsurface(u32),
    Region(Region),
    Other,
}

const GLOBALS: [(&Interface, u32); 8] = [
    (&t::WL_COMPOSITOR, 4),
    (&t::WL_SHM, 1),
    (&t::XDG_WM_BASE, 5),
    (&t::WL_OUTPUT, 4),
    (&t::WL_SEAT, 5),
    (&t::WL_SUBCOMPOSITOR, 1),
    (&t::WL_DATA_DEVICE_MANAGER, 3),
    (&t::ZXDG_DECORATION_MANAGER_V1, 1),
];
pub(super) struct Client {
    pub(super) hub: Arc<Hub>,
    socket: Arc<dyn SockOps>,
    counters: Arc<Counters>,
    pid: i32,
    uid: u32,
    accepted_keys: u64,
    opens: usize,
    tree_changed: bool,
    #[cfg(feature = "ktest")]
    stop_after_dispatch: bool,
    pub(super) decoder: Decoder<Rc<Received>>,
    pub(super) encoder: Encoder<InFlightFile>,
    pub(super) states: BTreeMap<u32, State>,
    held: Arc<AtomicUsize>,
    set: WaitSet,
    pub(super) serial: Serial,
    /// Outstanding (serial, xdg_surface id, map epoch), oldest first.
    configures: VecDeque<(u32, u32, u64)>,
    pub(super) seat: super::seat::Seat,
}
impl Client {
    fn new(
        hub: Arc<Hub>,
        socket: Arc<dyn SockOps>,
        counters: Arc<Counters>,
        pid: i32,
        uid: u32,
        accepted_keys: u64,
    ) -> Self {
        let set = WaitSet::new();
        if let Some(slot) = hub.clients.lock().iter_mut().find(|s| Arc::ptr_eq(&s.counters, &counters)) {
            slot.wait = Some(set.waker());
        }
        Self {
            hub,
            socket,
            counters,
            pid,
            uid,
            accepted_keys,
            opens: 0,
            tree_changed: false,
            #[cfg(feature = "ktest")]
            stop_after_dispatch: false,
            decoder: Decoder::new(),
            encoder: Encoder::new(),
            states: BTreeMap::new(),
            held: Arc::new(AtomicUsize::new(0)),
            set,
            serial: Serial::default(),
            configures: VecDeque::with_capacity(16),
            seat: super::seat::Seat::default(),
        }
    }
    fn bind(&mut self, id: u32, interface: &'static Interface, version: u32, state: State) -> Result<()> {
        self.decoder.objects_mut().insert(id, interface, version)?;
        self.states.insert(id, state);
        Ok(())
    }
    pub(super) fn child(&mut self, id: u32, interface: &'static Interface, parent: u32, state: State) -> Result<()> {
        self.decoder.objects_mut().insert_child(id, interface, parent)?;
        self.states.insert(id, state);
        Ok(())
    }
    pub(super) fn event(&mut self, id: u32, opcode: u16, args: Vec<A<()>>) -> Result<()> {
        match self.encoder.event(self.decoder.objects(), id, opcode, no_fd_args(args.clone())) {
            Err(EncodeError::Backlog) => {
                self.flush()?;
                self.encoder.event(self.decoder.objects(), id, opcode, no_fd_args(args))?;
            }
            result => result?,
        }
        Ok(())
    }
    pub(super) fn event_fd(
        &mut self,
        id: u32,
        opcode: u16,
        mut build: impl FnMut() -> Result<Vec<A<InFlightFile>>>,
    ) -> Result<()> {
        match self.encoder.event(self.decoder.objects(), id, opcode, build()?) {
            Err(EncodeError::Backlog) => {
                self.flush()?;
                self.encoder.event(self.decoder.objects(), id, opcode, build()?)?;
            }
            result => result?,
        }
        Ok(())
    }
    pub(super) fn delete(&mut self, id: u32) -> Result<()> {
        if let Err(e) = self.encoder.delete_id(self.decoder.objects_mut(), id) {
            if e != EncodeError::Backlog {
                return Err(e.into());
            }
            self.flush()?;
            self.encoder.delete_id(self.decoder.objects_mut(), id)?;
        }
        self.states.remove(&id);
        Ok(())
    }
    fn done(&mut self, id: u32, value: u32) -> Result<()> {
        self.event(id, 0, vec![A::Uint(value)])?;
        self.delete(id)
    }
    fn receive(&mut self, bytes: &[u8], rights: Vec<InFlightFile>) -> Result<()> {
        if rights.len() > lumen_wayland::MAX_RECEIVE_FDS {
            return Err(WireError::TooManyDescriptors.into());
        }
        if self.held.load(Ordering::Acquire) + rights.len() > 64 {
            return Err(memory("too many descriptors"));
        }
        let mut incoming = VecDeque::with_capacity(rights.len());
        for right in rights {
            let f = right.file();
            let accepted = f.access_mode() == AccessMode::ReadWrite
                && !f.is_path()
                && crate::vfs::tmpfs::as_tmpfs(&**f.inode()).is_some()
                && f.inode().stat().is_ok_and(|s| s.inode_type == InodeType::File);
            self.held.fetch_add(1, Ordering::AcqRel);
            // Invalid rights are disposed now, outside every socket and desktop lock.
            let file = if accepted {
                Some(right)
            } else {
                drop(right);
                None
            };
            incoming.push_back(Rc::new(Received { file, held: self.held.clone() }));
        }
        let mut input = bytes;
        while let Some(message) = self.decoder.next(&mut input, &mut incoming)? {
            self.dispatch(message)?;
            self.refresh_trees()?;
            #[cfg(feature = "ktest")]
            if self.stop_after_dispatch {
                self.hub.stop.store(true, Ordering::Release);
            }
            if self.hub.stop.load(Ordering::Acquire) {
                return Err(Fault::Closed("stopped"));
            }
            self.counters.objects.store(self.decoder.objects().len(), Ordering::Release);
        }
        Ok(())
    }
    pub(super) fn flush(&mut self) -> Result<()> {
        let (bytes, rights) = self.encoder.batch();
        if bytes.is_empty() {
            return Ok(());
        }
        let mut io = SendIo::kernel(bytes, true);
        let count = rights.len();
        if count > 0 {
            io.rights.try_reserve(count).map_err(|_| memory("rights send"))?;
            for right in rights {
                io.rights.push(right.kernel_clone().map_err(socket_fault)?);
            }
        }
        match self.socket.send(&mut io) {
            Ok(n) => {
                drop(io);
                if !self.encoder.consume_sent(n, if n > 0 { count } else { 0 }) {
                    return Err(Fault::Encode(EncodeError::Bug(WireError::Truncated)));
                }
                if n == 0 {
                    return Err(Fault::Closed("hangup"));
                }
                Ok(())
            }
            Err(errno::EAGAIN) => Ok(()),
            Err(e) => Err(socket_fault(e)),
        }
    }
    fn dispatch(&mut self, mut m: Message<Rc<Received>>) -> Result<()> {
        let id = m.object.id;
        match (m.object.interface.name, m.spec.name) {
            ("wl_display", "sync") => {
                let callback = m.new_id(0)?;
                self.child(callback, &t::WL_CALLBACK, id, State::Other)?;
                self.done(callback, self.serial.last())?;
            }
            ("wl_display", "get_registry") => {
                let registry = m.new_id(0)?;
                self.child(registry, &t::WL_REGISTRY, id, State::Other)?;
                for (i, (interface, version)) in GLOBALS.iter().enumerate() {
                    self.event(registry, 0, vec![A::Uint(i as u32 + 1), string(interface.name), A::Uint(*version)])?;
                }
            }
            ("wl_registry", "bind") => self.registry(&m)?,
            ("wl_compositor", "create_surface") => {
                self.child(m.new_id(0)?, &t::WL_SURFACE, id, State::Surface(Box::new(Surface::new())))?
            }
            ("wl_compositor", "create_region") => {
                self.child(m.new_id(0)?, &t::WL_REGION, id, State::Region(Region::new((i32::MAX, i32::MAX))))?
            }
            ("wl_shm", "create_pool") => {
                let new = m.new_id(0)?;
                let size = m.int(2)?;
                let fd = m.take_fd(1)?;
                if size <= 0 {
                    return Err(error(
                        "wl_shm",
                        id,
                        t::WlShmError::InvalidStride as u32,
                        format!("invalid size ({size})"),
                    ));
                }
                if fd.file.as_ref().is_none_or(|f| !f.file().inode().stat().is_ok_and(|s| s.size >= size as u64)) {
                    return Err(error("wl_shm", id, t::WlShmError::InvalidFd as u32, "invalid fd"));
                }
                self.child(new, &t::WL_SHM_POOL, id, State::Pool(Pool { file: fd, size: size as u64 }))?;
            }
            ("wl_shm_pool", "create_buffer") => {
                let Some(State::Pool(pool)) = self.states.get(&id) else {
                    return Err(WireError::InvalidObject(id).into());
                };
                let layout = BufferLayout::new(pool.size, m.int(1)?, m.int(2)?, m.int(3)?, m.int(4)?, m.uint(5)?)
                    .map_err(|e| e.protocol_error(id))?;
                let buffer = Rc::new(Buffer { file: pool.file.clone(), layout });
                self.child(m.new_id(0)?, &t::WL_BUFFER, id, State::Buffer(buffer))?;
            }
            ("wl_shm_pool", "resize") => {
                let size = m.int(0)?;
                let Some(State::Pool(pool)) = self.states.get_mut(&id) else {
                    return Err(WireError::InvalidObject(id).into());
                };
                if size < 0 || (size as u64) < pool.size {
                    return Err(error("wl_shm_pool", id, t::WlShmError::InvalidFd as u32, "shrinking pool invalid"));
                }
                pool.size = size as u64;
            }
            ("xdg_wm_base", "get_xdg_surface") => {
                let sid = m.object(1)?.ok_or(WireError::InvalidObject(0))?;
                let xdg = m.new_id(0)?;
                self.with_surface(sid, |c, s| {
                    if s.xdg.is_some() || s.cursor || s.sub_role {
                        return Err(error(
                            "xdg_wm_base",
                            id,
                            t::XdgWmBaseError::Role as u32,
                            "surface already has a role",
                        ));
                    }
                    if s.current.is_some() || s.pending_attach.as_ref().is_some_and(Option::is_some) {
                        return Err(error(
                            "xdg_wm_base",
                            id,
                            t::XdgWmBaseError::InvalidSurfaceState as u32,
                            "surface already has a buffer",
                        ));
                    }
                    c.child(xdg, &t::XDG_SURFACE, id, State::Xdg(sid))?;
                    s.xdg = Some(xdg);
                    Ok(())
                })?;
            }
            ("xdg_wm_base", "create_positioner") => self.child(m.new_id(0)?, &t::XDG_POSITIONER, id, State::Other)?,
            ("wl_surface", _) => self.with_surface(id, |c, s| c.surface_request(s, &m))?,
            ("xdg_surface", _) | ("xdg_toplevel", _) | ("xdg_popup", _) => {
                let sid = match self.states.get(&id) {
                    Some(State::Xdg(s) | State::Top(s) | State::Popup(s)) => *s,
                    _ => return Err(WireError::InvalidObject(id).into()),
                };
                self.with_surface(sid, |c, s| c.xdg_request(sid, s, &m))?;
            }
            ("wl_region", "add") => {
                let r = rect(&m)?;
                if let Some(State::Region(region)) = self.states.get_mut(&id) {
                    region.add(r);
                }
            }
            ("wl_region", "subtract") => {
                let cut = rect(&m)?.clip((i32::MAX, i32::MAX));
                if let Some(State::Region(region)) = self.states.get_mut(&id) {
                    subtract(region, cut);
                }
            }
            ("wl_subcompositor", _) | ("wl_subsurface", _) => self.subsurface_request(&m)?,
            ("zxdg_decoration_manager_v1", _) | ("zxdg_toplevel_decoration_v1", _) => self.decoration_request(&m)?,
            ("wl_data_device_manager", _) | ("wl_data_source", _) | ("wl_data_device", _) => {
                self.data_device_request(&m)?
            }
            ("wl_seat", _) | ("wl_keyboard", _) | ("wl_pointer", _) => self.seat_request(&m)?,
            (_, "destroy" | "release") => {
                self.delete(id)?;
            }
            ("xdg_positioner", _) | ("xdg_wm_base", "pong") => {}
            _ => {
                log::debug!(target: "wayland", "client pid {} unhandled {}#{}.{}", self.pid, m.object.interface.name, id, m.spec.name);
                return Err(WireError::InvalidMethod { object: m.object, opcode: m.opcode }.into());
            }
        }
        Ok(())
    }
    fn registry(&mut self, m: &Message<Rc<Received>>) -> Result<()> {
        let name = m.uint(0)?;
        let requested = core::str::from_utf8(m.string(1)?.unwrap_or(b"")).unwrap_or("?");
        let version = m.uint(2)?;
        let err = |text| error("wl_registry", m.object.id, t::WlDisplayError::InvalidObject as u32, text);
        let Some(&(interface, offered)) = name.checked_sub(1).and_then(|n| GLOBALS.get(n as usize)) else {
            return Err(err(format!("invalid global {requested} ({name})")));
        };
        if requested != interface.name {
            return Err(err(format!(
                "invalid interface for global {name}: have {requested}, wanted {}",
                interface.name
            )));
        }
        if version == 0 {
            return Err(err(format!("invalid version for global {requested} ({name}): 0 is not a valid version")));
        }
        if version > offered {
            return Err(err(format!(
                "invalid version for global {requested} ({name}): have {offered}, wanted {version}"
            )));
        }
        let id = m.new_id(3)?;
        self.bind(id, interface, version, State::Other)?;
        log::debug!(target: "wayland", "client pid {} bound {} v{version}", self.pid, interface.name);
        if interface.name == "wl_shm" {
            self.event(id, 0, vec![A::Uint(t::WlShmFormat::Argb8888 as u32)])?;
            self.event(id, 0, vec![A::Uint(t::WlShmFormat::Xrgb8888 as u32)])?;
        }
        if interface.name == "wl_output" {
            let (w, h) = self.hub.desktop.screen_size().ok_or_else(|| memory("no desktop"))?;
            self.event(
                id,
                0,
                vec![
                    A::Int(0),
                    A::Int(0),
                    A::Int(0),
                    A::Int(0),
                    A::Int(0),
                    string("Lumen"),
                    string("virtual"),
                    A::Int(0),
                ],
            )?;
            self.event(
                id,
                1,
                vec![
                    A::Uint(t::WlOutputMode::Current as u32 | t::WlOutputMode::Preferred as u32),
                    A::Int(w as i32),
                    A::Int(h as i32),
                    A::Int(60000),
                ],
            )?;
            if version >= 2 {
                self.event(id, 3, vec![A::Int(1)])?;
            }
            if version >= 4 {
                self.event(id, 4, vec![string("LUMEN-1")])?;
                self.event(id, 5, vec![string("Lumen virtual output")])?;
            }
            if version >= 2 {
                self.event(id, 2, vec![])?;
            }
        }
        if interface.name == "wl_seat" {
            self.on_bind_seat(id, version)?;
        }
        Ok(())
    }
    pub(super) fn with_surface(
        &mut self,
        id: u32,
        f: impl FnOnce(&mut Self, &mut Surface) -> Result<()>,
    ) -> Result<()> {
        let Some(State::Surface(mut surface)) = self.states.remove(&id) else {
            return Err(WireError::InvalidObject(id).into());
        };
        let result = f(self, &mut surface);
        if self.decoder.objects().get(id).is_some() {
            self.states.insert(id, State::Surface(surface));
        }
        result
    }
    fn surface_request(&mut self, s: &mut Surface, m: &Message<Rc<Received>>) -> Result<()> {
        let id = m.object.id;
        match m.spec.name {
            "destroy" => {
                if s.xdg.is_some() {
                    return Err(error(
                        "wl_surface",
                        id,
                        t::WlSurfaceError::DefunctRoleObject as u32,
                        "surface destroyed before its role object",
                    ));
                }
                self.destroy_surface_tree(id, s)?;
                self.seat_keyboard_leave(id)?;
                self.seat_pointer_leave(id)?;
                for callback in s
                    .callbacks
                    .drain(..)
                    .chain(s.ready_callbacks.drain(..))
                    .chain(s.waiting.drain(..).map(|(id, _)| id))
                    .chain(s.cursor_waiting.drain(..).map(|(id, _, _, _)| id))
                {
                    self.delete(callback)?;
                }
                self.delete(id)?;
            }
            "attach" => {
                let attached = if let Some(buffer_id) = m.object(0)? {
                    let Some(State::Buffer(buffer)) = self.states.get(&buffer_id) else {
                        return Err(WireError::InvalidObject(buffer_id).into());
                    };
                    Some(Attached { id: buffer_id, buffer: buffer.clone() })
                } else {
                    None
                };
                s.pending_attach = Some(attached);
            }
            "damage" => s.damage.add(rect(m)?),
            "damage_buffer" => s.buffer_damage.add(rect(m)?),
            "frame" => {
                let id = m.new_id(0)?;
                self.child(id, &t::WL_CALLBACK, m.object.id, State::Other)?;
                s.callbacks.push(id);
            }
            "set_buffer_scale" => {
                let scale = m.int(0)?;
                transform::check_scale(scale).map_err(|e| e.protocol_error(id))?;
                s.scale = scale;
            }
            "set_buffer_transform" => {
                s.transform = transform::check_transform(m.int(0)?).map_err(|e| e.protocol_error(id))?;
            }
            "set_opaque_region" | "set_input_region" => {
                let _ = m.object(0)?;
            }
            "commit" => self.commit_tree(id, s)?,
            _ => return Err(WireError::InvalidMethod { object: m.object, opcode: m.opcode }.into()),
        }
        Ok(())
    }
    fn xdg_request(&mut self, sid: u32, s: &mut Surface, m: &Message<Rc<Received>>) -> Result<()> {
        let id = m.object.id;
        match (m.object.interface.name, m.spec.name) {
            ("xdg_surface", "get_toplevel" | "get_popup") => {
                if s.top.is_some() || s.popup.is_some() {
                    return Err(error(
                        "xdg_surface",
                        id,
                        t::XdgSurfaceError::AlreadyConstructed as u32,
                        "surface already constructed",
                    ));
                }
                let new = m.new_id(0)?;
                if m.spec.name == "get_toplevel" {
                    self.child(new, &t::XDG_TOPLEVEL, id, State::Top(sid))?;
                    s.top = Some(new);
                } else {
                    self.child(new, &t::XDG_POPUP, id, State::Popup(sid))?;
                    s.popup = Some(new);
                    self.configure(s)?;
                    self.event(new, 1, vec![])?;
                }
            }
            ("xdg_surface", "ack_configure") => {
                let serial = m.uint(0)?;
                let Some(at) = self.configures.iter().position(|&(n, x, _)| n == serial && x == id) else {
                    return Err(error(
                        "xdg_surface",
                        id,
                        t::XdgSurfaceError::InvalidSerial as u32,
                        "invalid configure serial",
                    ));
                };
                let epoch = self.configures[at].2;
                let mut i = 0;
                self.configures.retain(|&(_, x, _)| {
                    let keep = x != id || i > at;
                    i += 1;
                    keep
                });
                s.acked |= epoch == s.map_epoch;
                if s.configure_pending {
                    self.configure(s)?;
                }
            }
            ("xdg_surface", "set_window_geometry") => {
                let r = rect(m)?;
                if r.width <= 0 || r.height <= 0 {
                    return Err(error(
                        "xdg_surface",
                        id,
                        t::XdgSurfaceError::InvalidSize as u32,
                        "invalid window geometry size",
                    ));
                }
                s.geometry = Some(r);
            }
            ("xdg_toplevel", "set_title" | "set_app_id") => {
                // The codec already validated UTF-8, replaced unsafe characters and capped at 256 bytes.
                let previous = s.title().to_string();
                let text = core::str::from_utf8(m.string(0)?.unwrap_or(b""))
                    .map_err(|_| WireError::InvalidArguments { object: m.object, request: m.spec.name })?
                    .to_string();
                if (m.spec.name == "set_title" && s.title == text) || (m.spec.name == "set_app_id" && s.app_id == text)
                {
                    return Ok(());
                }
                if m.spec.name == "set_title" {
                    s.title = text;
                } else {
                    s.app_id = text;
                }
                if previous != s.title()
                    && let Some(mapped) = &s.mapped
                {
                    self.hub.desktop.set_title(mapped.handle.id(), s.title());
                }
                s.publish(self.pid);
            }
            ("xdg_toplevel", "set_minimized") => {
                if let Some(mapped) = &s.mapped {
                    self.hub.desktop.minimize(mapped.handle.id());
                }
            }
            (_, "destroy") => {
                if s.top == Some(id) {
                    if let Some(decoration) = s.decoration {
                        return Err(error(
                            "zxdg_toplevel_decoration_v1",
                            decoration,
                            2,
                            "toplevel destroyed before decoration",
                        ));
                    }
                    s.top = None;
                    self.unmap(sid, s)?;
                    s.current = None;
                }
                if s.popup == Some(id) {
                    s.popup = None;
                }
                if s.xdg == Some(id) {
                    if s.top.is_some() || s.popup.is_some() {
                        return Err(error(
                            "xdg_surface",
                            id,
                            t::XdgSurfaceError::DefunctRoleObject as u32,
                            "role object must be destroyed first",
                        ));
                    }
                    s.xdg = None;
                    self.configures.retain(|&(_, x, _)| x != id);
                }
                self.delete(id)?;
            }
            ("xdg_toplevel", "set_maximized" | "unset_maximized" | "set_fullscreen" | "unset_fullscreen") => {
                if s.configured {
                    self.configure(s)?;
                }
            }
            ("xdg_toplevel", _) | ("xdg_popup", "grab" | "reposition") => {}
            _ => return Err(WireError::InvalidMethod { object: m.object, opcode: m.opcode }.into()),
        }
        Ok(())
    }
    fn unmap(&mut self, sid: u32, s: &mut Surface) -> Result<()> {
        self.seat_keyboard_leave(sid)?;
        self.seat_pointer_leave(sid)?;
        // Reassign callbacks to the next window's first commit, whose sequence starts afresh.
        s.callbacks.extend(s.waiting.drain(..).map(|(id, _)| id));
        s.mapped = None;
        s.copy = None;
        s.focused = false;
        s.configured = false;
        s.acked = false;
        s.configure_pending = false;
        s.title.clear();
        s.app_id.clear();
        s.map_epoch = s.map_epoch.wrapping_add(1);
        s.damage.clear();
        s.buffer_damage.clear();
        Ok(())
    }
    fn configure(&mut self, s: &mut Surface) -> Result<()> {
        let Some(xdg) = s.xdg else { return Ok(()) };
        if self.configures.len() == 16 {
            if let Some(at) = self.configures.iter().position(|&(_, x, epoch)| x == xdg && epoch != s.map_epoch) {
                // Bound the queue without letting an old map starve the new one's handshake.
                self.configures.remove(at);
            } else {
                s.configure_pending = true;
                return Ok(());
            }
        }
        if let Some(top) = s.top {
            if !s.configured && self.decoder.objects().get(top).is_some_and(|o| o.version >= 5) {
                self.event(
                    top,
                    3,
                    vec![A::Array((t::XdgToplevelWmCapabilities::Minimize as u32).to_le_bytes().to_vec())],
                )?;
            }
            let states =
                if s.focused { (t::XdgToplevelState::Activated as u32).to_le_bytes().to_vec() } else { vec![] };
            self.event(top, 0, vec![A::Int(0), A::Int(0), A::Array(states)])?;
        } else if let Some(popup) = s.popup {
            self.event(popup, 0, vec![A::Int(0), A::Int(0), A::Int(1), A::Int(1)])?;
        } else {
            return Ok(());
        }
        if let Some(decoration) = s.decoration {
            self.event(decoration, 0, vec![A::Uint(2)])?;
        }
        let serial = self.serial.next_serial();
        self.event(xdg, 0, vec![A::Uint(serial)])?;
        self.configures.push_back((serial, xdg, s.map_epoch));
        s.configured = true;
        s.configure_pending = false;
        Ok(())
    }
    fn commit(&mut self, sid: u32, s: &mut Surface) -> Result<()> {
        if let Some(xdg) = s.xdg
            && s.top.is_none()
            && s.popup.is_none()
        {
            return Err(error(
                "xdg_surface",
                xdg,
                t::XdgSurfaceError::NotConstructed as u32,
                "xdg_surface must have a role",
            ));
        }
        let attaching = s.pending_attach.is_some();
        let null = s.pending_attach.as_ref().is_some_and(Option::is_none);
        if let Some(next) = s.pending_attach.take() {
            s.current = next;
        }
        if null && s.mapped.is_some() {
            self.unmap(sid, s)?;
            return Ok(());
        }
        if s.cursor {
            if let Some(attached) = s.current.clone() {
                let layout = attached.buffer.layout;
                let size = (layout.width() as i32, layout.height() as i32);
                transform::check_size(s.scale, size).map_err(|e| e.protocol_error(sid))?;
                if attaching {
                    self.release_buffer(&attached)?;
                }
            }
            self.schedule_cursor_callbacks(sid, s)?;
            s.damage.clear();
            s.buffer_damage.clear();
            return Ok(());
        }
        let Some(attached) = s.current.clone() else {
            if !s.configured {
                self.configure(s)?;
            }
            return Ok(());
        };
        let layout = attached.buffer.layout;
        let size = (layout.width() as i32, layout.height() as i32);
        transform::check_size(s.scale, size).map_err(|e| e.protocol_error(sid))?;
        if s.xdg.is_none() || s.popup.is_some() {
            if attaching {
                self.release_buffer(&attached)?;
            }
            for callback in s.callbacks.drain(..) {
                self.done(callback, super::seat::now_ms())?;
            }
            return Ok(());
        }
        let Some(xdg) = s.xdg else { return Ok(()) };
        if !s.acked {
            return Err(error(
                "xdg_surface",
                xdg,
                t::XdgSurfaceError::UnconfiguredBuffer as u32,
                "buffer committed before configure acknowledged",
            ));
        }
        let full = transform::to_surface(Rect::new(0, 0, size.0, size.1), s.transform, s.scale, size)
            .map_err(|e| e.protocol_error(sid))?;
        let geometry = s.geometry.unwrap_or(full).clip((full.width, full.height));
        let (w, h) = (geometry.width as u32, geometry.height as u32);
        let (sw, sh) = self.hub.desktop.screen_size().ok_or_else(|| memory("no desktop"))?;
        if w == 0 || h == 0 {
            return Err(memory("window geometry clips to empty"));
        }
        if w > sw || h > sh {
            return Err(memory("window is larger than the screen"));
        }
        let bytes = (w as usize)
            .checked_mul(h as usize)
            .and_then(|n| n.checked_mul(8))
            .ok_or_else(|| memory("surface size overflow"))?;
        let first = s.mapped.is_none();
        let copy_key = CopyKey { geometry, scale: s.scale, transform: s.transform, buffer_size: size };
        let resized = s.mapped.as_mut().is_some_and(|m| {
            let surface = m.handle.surface_mut();
            (surface.width(), surface.height()) != (w, h)
        });
        if first {
            if self.opens >= 1024 {
                return Err(memory("too many window opens"));
            }
            self.hub.charge(self.uid, &self.counters, None, bytes).map_err(memory)?;
            let focus = if self.opens == 0 { Focus::Take } else { Focus::Keep };
            let handle =
                match self.hub.desktop.open_window_in_since(&self.set, s.title(), (w, h), focus, self.accepted_keys) {
                    Ok(h) => h,
                    Err(e) => {
                        self.counters.windows.fetch_sub(1, Ordering::AcqRel);
                        self.counters.memory.fetch_sub(bytes, Ordering::AcqRel);
                        return Err(memory(e.to_string()));
                    }
                };
            log::info!(target: "wayland", "client pid {}: window {} opened ({})", self.pid, handle.id(), EscapedField(s.title()));
            s.mapped = Some(Mapped {
                handle,
                copy_key: None,
                geometry_origin: (geometry.x, geometry.y),
                bytes,
                counters: self.counters.clone(),
            });
            self.opens += 1;
        } else if resized {
            let mapped = s.mapped.as_mut().ok_or_else(|| memory("window missing"))?;
            // Keep the old reservation until resize succeeds. Otherwise a
            // failed shrink could restore bytes another client has consumed.
            let reserved = bytes.max(mapped.bytes);
            self.hub.charge(self.uid, &self.counters, Some(mapped.bytes), reserved).map_err(memory)?;
            let resized = if attaching { mapped.handle.resize(w, h) } else { mapped.handle.resize_preserving(w, h) };
            if let Err(e) = resized {
                self.counters.memory.fetch_sub(reserved - mapped.bytes, Ordering::AcqRel);
                return Err(memory(e.to_string()));
            }
            // Even a preserving resize discards pixels or adds black; a later attach must refill them.
            mapped.copy_key = None;
            self.counters.memory.fetch_sub(reserved - bytes, Ordering::AcqRel);
            mapped.bytes = bytes;
        }
        if !s.tree.pending.is_empty() || s.copy.is_some() || layout.format() == t::WlShmFormat::Argb8888 as u32 {
            self.ensure_copy(s, w, h)?;
        }
        let mapped = s.mapped.as_mut().ok_or_else(|| memory("window missing"))?;
        mapped.geometry_origin = (geometry.x, geometry.y);
        let full_copy = mapped.copy_key != Some(copy_key);
        let mut damage = Region::new((w as i32, h as i32));
        if full_copy {
            damage.add(Rect::new(0, 0, w as i32, h as i32));
        } else {
            for r in s.damage.rectangles() {
                damage.add(Rect::new(
                    r.x.saturating_sub(geometry.x),
                    r.y.saturating_sub(geometry.y),
                    r.width,
                    r.height,
                ));
            }
            for r in s.buffer_damage.rectangles() {
                let r = transform::to_surface(*r, s.transform, s.scale, size).map_err(|e| e.protocol_error(sid))?;
                damage.add(Rect::new(
                    r.x.saturating_sub(geometry.x),
                    r.y.saturating_sub(geometry.y),
                    r.width,
                    r.height,
                ));
            }
        }
        bound_damage(&mut damage, w, h);
        if attaching {
            let live =
                matches!(self.states.get(&attached.id), Some(State::Buffer(b)) if Rc::ptr_eq(b, &attached.buffer));
            copy_pixels_inner(
                s.copy.is_some(),
                &attached,
                geometry,
                s.scale,
                s.transform,
                damage.rectangles(),
                s.copy.as_mut().map_or_else(|| mapped.handle.surface_mut(), |copy| &mut copy.pixels),
                &self.hub.stop,
            )
            .map_err(|e| buffer_copy_fault(e, live))?;
            if s.copy.is_none() {
                for pixel in mapped.handle.surface_mut().pixels_mut() {
                    *pixel &= 0xff_ffff;
                }
            }
            if full_copy {
                mapped.copy_key = Some(copy_key);
            }
        } else if !resized {
            damage.clear();
        }
        let rects: Vec<_> = damage
            .rectangles()
            .iter()
            .map(|r| lumen_gfx::Rect::new(r.x, r.y, r.width as u32, r.height as u32))
            .collect();
        let sequence = mapped.handle.commit(&rects);
        s.waiting.extend(s.callbacks.drain(..).map(|id| (id, sequence)));
        if !s.waiting.is_empty() {
            mapped.handle.request_present();
        }
        s.damage.clear();
        s.buffer_damage.clear();
        if attaching {
            self.release_buffer(&attached)?;
        }
        s.commits = s.commits.wrapping_add(1);
        self.counters.commits.fetch_add(1, Ordering::AcqRel);
        s.publish(self.pid);
        Ok(())
    }
    fn schedule_cursor_callbacks(&mut self, sid: u32, s: &mut Surface) -> Result<()> {
        if s.callbacks.is_empty() {
            return Ok(());
        }
        if let Some(target) = self.seat.pointer_surface().filter(|&t| t != sid)
            && let Some(State::Surface(target_s)) = self.states.get_mut(&target)
            && let Some(mapped) = target_s.mapped.as_mut()
        {
            let target_wid = mapped.handle.id();
            let seq = mapped.handle.commit(&[]);
            mapped.handle.request_present();
            s.cursor_waiting.extend(s.callbacks.drain(..).map(|cb| (cb, target, target_wid, seq)));
            return Ok(());
        }
        let now = super::seat::now_ms();
        for callback in s.callbacks.drain(..) {
            self.done(callback, now)?;
        }
        Ok(())
    }
    fn release_buffer(&mut self, attached: &Attached) -> Result<()> {
        // A destroyed id may already name another object; never release that object.
        if matches!(self.states.get(&attached.id), Some(State::Buffer(b)) if Rc::ptr_eq(b, &attached.buffer)) {
            self.event(attached.id, 0, vec![])?;
        }
        Ok(())
    }
    fn service(&mut self) -> Result<()> {
        let surfaces: Vec<_> =
            self.states.iter().filter_map(|(&id, s)| matches!(s, State::Surface(_)).then_some(id)).collect();
        let mut focused_requests = Vec::new();
        loop {
            let windows: Vec<_> = surfaces
                .iter()
                .filter_map(|sid| match self.states.get(sid) {
                    Some(State::Surface(s)) => s.mapped.as_ref().map(|m| &m.handle),
                    _ => None,
                })
                .collect();
            let Some(wid) = self.hub.desktop.oldest_seat_window(&windows) else { break };
            // `wid` came from this list of mapped surfaces, so the search finds it.
            let Some(sid) = surfaces.iter().copied().find(|sid| {
                matches!(self.states.get(sid), Some(State::Surface(s)) if s.mapped.as_ref().is_some_and(|m| m.handle.id() == wid))
            }) else {
                break;
            };
            self.with_surface(sid, |c, s| {
                let drain_result: Result<()> = (|| {
                    if let Some(event) = s.mapped.as_mut().and_then(|m| m.handle.next_event()) {
                        let (gx, gy) = s.mapped.as_ref().map_or((0, 0), |m| m.geometry_origin);
                        let position = |x: i32, y: i32| (x.saturating_add(gx), y.saturating_add(gy));
                        match event {
                            WindowEvent::FocusGained { mods, logo } => {
                                s.focused = true;
                                c.configure(s)?;
                                c.seat_keyboard_enter(
                                    sid,
                                    lumen_wayland::keymap::xkb_modifiers(mods, logo != 0, c.hub.keymap.has_altgr),
                                    logo,
                                )?;
                            }
                            WindowEvent::FocusLost => {
                                s.focused = false;
                                c.configure(s)?;
                                c.seat_keyboard_leave(sid)?;
                            }
                            WindowEvent::Lost => {
                                c.seat_keyboard_leave(sid)?;
                                c.seat_pointer_leave(sid)?;
                            }
                            WindowEvent::Key(ke) => {
                                c.seat_key(sid, s.focused, ke)?;
                            }
                            WindowEvent::PointerEnter { x, y } => {
                                let (x, y) = position(x, y);
                                c.seat_pointer_enter(sid, x, y)?;
                            }
                            WindowEvent::PointerLeave => {
                                c.seat_pointer_leave(sid)?;
                            }
                            WindowEvent::PointerMove { x, y, .. } => {
                                let (x, y) = position(x, y);
                                c.seat_pointer_motion(sid, x, y)?;
                            }
                            WindowEvent::PointerDown { x, y, button, .. } => {
                                let (x, y) = position(x, y);
                                c.seat_pointer_button(sid, x, y, button, true)?;
                            }
                            WindowEvent::PointerUp { x, y, button, .. } => {
                                let (x, y) = position(x, y);
                                c.seat_pointer_button(sid, x, y, button, false)?;
                            }
                            WindowEvent::Close => {
                                if let Some(top) = s.top {
                                    c.event(top, 1, vec![])?;
                                }
                            }
                            WindowEvent::Request(request) => {
                                if let Ok(started) = request.start() {
                                    use lumen_ui::{Action, InvokeError, Role, Served};
                                    let res = if started.node() != s.node.get() {
                                        Ok(Served::Error(InvokeError::NoNode))
                                    } else {
                                        match started.action() {
                                            Action::Focus => {
                                                if let Some(mapped) = &s.mapped {
                                                    c.hub.desktop.focus(mapped.handle.id());
                                                }
                                                // Answer after draining the resulting FocusGained event.
                                                focused_requests.push((sid, started));
                                                return Ok(());
                                            }
                                            Action::Type(text) => c.surface_type(sid, s, text),
                                            Action::Key(name) => c.surface_key(sid, s, name),
                                            other => {
                                                Ok(Served::Error(InvokeError::NotAllowed(Role::Surface, other.kind())))
                                            }
                                        }
                                    };
                                    match res {
                                        Ok(served) => started.finish(crate::ui::Answer::Ran(served)),
                                        Err(fault) => {
                                            started.finish(disconnected_answer());
                                            return Err(fault);
                                        }
                                    }
                                }
                            }
                            WindowEvent::Theme(_) => {}
                        }
                    }
                    Ok(())
                })();
                if let Err(fault) = drain_result {
                    for (_, request) in focused_requests.drain(..) {
                        request.finish(disconnected_answer());
                    }
                    return Err(fault);
                }
                s.publish(c.pid);
                Ok(())
            })?;
        }
        for (sid, request) in focused_requests {
            let served = match self.states.get(&sid) {
                Some(State::Surface(s)) => super::seat::surface_row(s),
                _ => lumen_ui::Served::Failed(String::from("surface destroyed")),
            };
            request.finish(crate::ui::Answer::Ran(served));
        }
        for sid in surfaces {
            self.with_surface(sid, |c, s| {
                if s.configure_pending {
                    c.configure(s)?;
                }
                let presented = s.mapped.as_ref().map_or(0, |m| m.handle.presented());
                let mut i = 0;
                while i < s.waiting.len() {
                    if s.waiting[i].1 <= presented {
                        let (callback, _) = s.waiting.remove(i);
                        c.done(callback, super::seat::now_ms())?;
                        s.frames = s.frames.wrapping_add(1);
                        c.counters.frames.fetch_add(1, Ordering::AcqRel);
                    } else {
                        i += 1;
                    }
                }
                s.publish(c.pid);
                let mut ci = 0;
                while ci < s.cursor_waiting.len() {
                    let (cb, target_sid, target_wid, seq) = s.cursor_waiting[ci];
                    let target_presented = match c.states.get(&target_sid) {
                        Some(State::Surface(ts)) => {
                            ts.mapped.as_ref().filter(|m| m.handle.id() == target_wid).map(|m| m.handle.presented())
                        }
                        _ => None,
                    };
                    if target_presented.is_none_or(|p| seq <= p) {
                        s.cursor_waiting.remove(ci);
                        c.done(cb, super::seat::now_ms())?;
                    } else {
                        ci += 1;
                    }
                }
                Ok(())
            })?;
        }
        Ok(())
    }
    fn run_loop(&mut self) -> Fault {
        let mut buf = vec![0; 4096];
        loop {
            if self.hub.stop.load(Ordering::Acquire) {
                return Fault::Closed("stopped");
            }
            if let Err(e) = self.service().and_then(|_| self.flush()) {
                return e;
            }
            // Bound work between desktop/stop checks even for a continuously writing client.
            for _ in 0..16 {
                if self.hub.stop.load(Ordering::Acquire) {
                    return Fault::Closed("stopped");
                }
                let mut io = RecvIo { iov: UserIovec::from_kernel_output(&mut buf), flags: 0, nonblock: true };
                match self.socket.recv(&mut io) {
                    Ok(received) if received.bytes == 0 => return Fault::Closed("hangup"),
                    Ok(received) => {
                        if let Err(e) = self.receive(&buf[..received.bytes], received.rights).and_then(|_| self.flush())
                        {
                            return e;
                        }
                    }
                    Err(errno::EAGAIN) => break,
                    Err(e) => return socket_fault(e),
                }
            }
            if let Err(e) = self.service().and_then(|_| self.flush()) {
                return e;
            }
            let windows: Vec<_> = self
                .states
                .values()
                .filter_map(|s| match s {
                    State::Surface(s) => s.mapped.as_ref().map(|m| &m.handle),
                    _ => None,
                })
                .collect();
            self.set.wait(&*self.socket, !self.encoder.batch().0.is_empty(), &windows, &self.hub.stop);
        }
    }
    fn backlog_reason(&self) -> String {
        super::warn_once(&super::BACKLOG_WARNING, format_args!("client pid {} is not reading: dropped", self.pid));
        EncodeError::Backlog.close_reason().to_string()
    }
    fn finish(&mut self, fault: Fault) -> String {
        let protocol = match &fault {
            Fault::Wire(e) => e.protocol_error(),
            Fault::Protocol(e) => Some(e.clone()),
            _ => None,
        };
        let mut reason = match &fault {
            Fault::Wire(e) => e.close_reason().unwrap_or_default().to_string(),
            Fault::Protocol(_) => String::from("protocol error"),
            Fault::Encode(EncodeError::Backlog) => self.backlog_reason(),
            Fault::Encode(e) => {
                log::error!(target: "wayland", "client pid {}: encoder bug: {e:?}", self.pid);
                e.close_reason().to_string()
            }
            Fault::Closed(reason) => (*reason).to_string(),
            Fault::Socket(e) => format!("errno {e}"),
        };
        if let Some(mut e) = protocol {
            e.message.truncate(lumen_app_api::text::prefix(&e.message, 127).len());
            reason = format!("protocol error on {}#{}: {} {}", e.interface, e.object_id, e.code, e.message);
            if let Err(encode) = self.event(1, 0, vec![A::Object(e.object_id), A::Uint(e.code), string(&e.message)]) {
                match encode {
                    Fault::Encode(EncodeError::Backlog) => {
                        reason = self.backlog_reason();
                    }
                    Fault::Closed(why) => reason = why.to_string(),
                    Fault::Socket(errno) => reason = format!("errno {errno}"),
                    other => {
                        super::warn_once(
                            &super::ERROR_WARNING,
                            format_args!("client pid {}: error event: {other:?}", self.pid),
                        );
                    }
                }
            }
        }
        match self.flush() {
            Err(Fault::Closed(why)) => reason = why.to_string(),
            Err(Fault::Socket(errno)) => reason = format!("errno {errno}"),
            _ => {}
        }
        super::close(&*self.socket);
        self.states.clear();
        if self.hub.stop.load(Ordering::Acquire) {
            reason = String::from("stopped");
        }
        reason
    }
}

/// A single bounded log field, with terminal and Unicode controls escaped.
struct EscapedField<'a>(&'a str);
impl core::fmt::Display for EscapedField<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let text = lumen_app_api::text::prefix(self.0, 256);
        for c in text.chars() {
            if lumen_wayland::is_unsafe_text_char(c) {
                write!(f, "{}", c.escape_unicode())?;
            } else {
                write!(f, "{c}")?;
            }
        }
        Ok(())
    }
}

/// Subtract into at most four pieces per input rectangle; Region keeps the cap.
fn subtract(region: &mut Region, cut: Rect) {
    if cut.is_empty() {
        return;
    }
    let old = region.rectangles().to_vec();
    region.clear();
    for r in old {
        let left = r.x.max(cut.x);
        let top = r.y.max(cut.y);
        let right = (r.x + r.width).min(cut.x + cut.width);
        let bottom = (r.y + r.height).min(cut.y + cut.height);
        if right <= left || bottom <= top {
            region.add(r);
        } else {
            region.add(Rect::new(r.x, r.y, r.width, top - r.y));
            region.add(Rect::new(r.x, bottom, r.width, r.y + r.height - bottom));
            region.add(Rect::new(r.x, top, left - r.x, bottom - top));
            region.add(Rect::new(right, top, r.x + r.width - right, bottom - top));
        }
    }
}

fn rect(m: &Message<Rc<Received>>) -> Result<Rect> {
    Ok(Rect::new(m.int(0)?, m.int(1)?, m.int(2)?, m.int(3)?))
}

fn buffer_copy_fault(fault: Fault, live: bool) -> Fault {
    match fault {
        Fault::Protocol(mut e) if !live && e.interface == "wl_buffer" => {
            e.interface = "wl_display";
            e.object_id = 1;
            e.code = t::WlDisplayError::Implementation as u32;
            Fault::Protocol(e)
        }
        other => other,
    }
}

fn socket_fault(e: u32) -> Fault {
    if matches!(e, errno::EPIPE | errno::ECONNRESET) { Fault::Closed("hangup") } else { Fault::Socket(e) }
}

/// Bound repeated overlapping damage independently of the protocol Region cap.
fn bound_damage(damage: &mut Region, w: u32, h: u32) {
    let area: u64 = damage.rectangles().iter().map(|r| r.width as u64 * r.height as u64).sum();
    if area > u64::from(w) * u64::from(h) {
        let (mut x, mut y, mut right, mut bottom) = (w as i32, h as i32, 0, 0);
        for r in damage.rectangles() {
            x = x.min(r.x);
            y = y.min(r.y);
            right = right.max(r.x + r.width);
            bottom = bottom.max(r.y + r.height);
        }
        damage.clear();
        damage.add(Rect::new(x, y, right - x, bottom - y));
    }
}

/// Copy damaged pixels by source row spans, including rotated/scaled buffers.
/// Scratch space is bounded by the source pixel row (never its stride padding).
#[allow(clippy::too_many_arguments, reason = "copy geometry, destination and cancellation are independent")]
fn copy_pixels_inner(
    alpha: bool,
    a: &Attached,
    geometry: Rect,
    scale: i32,
    transform: t::WlOutputTransform,
    damage: &[Rect],
    target: &mut lumen_gfx::Surface,
    stop: &core::sync::atomic::AtomicBool,
) -> Result<()> {
    let layout = a.buffer.layout;
    let bad = || error("wl_buffer", a.id, t::WlShmError::InvalidFd as u32, "error accessing SHM buffer");
    let file = a.buffer.file.file.as_ref().ok_or_else(bad)?.file();
    let (w, h) = (layout.width() as i64, layout.height() as i64);
    use t::WlOutputTransform as T;
    let rotated = matches!(transform, T::Value90 | T::Value270 | T::Flipped90 | T::Flipped270);
    let source = |dx: i32, dy: i32| {
        let x = (i64::from(dx) + i64::from(geometry.x)) * i64::from(scale);
        let y = (i64::from(dy) + i64::from(geometry.y)) * i64::from(scale);
        match transform {
            T::Normal => (x, y),
            T::Value90 => (y, h - 1 - x),
            T::Value180 => (w - 1 - x, h - 1 - y),
            T::Value270 => (w - 1 - y, x),
            T::Flipped => (w - 1 - x, y),
            T::Flipped90 => (y, x),
            T::Flipped180 => (x, h - 1 - y),
            T::Flipped270 => (w - 1 - y, h - 1 - x),
        }
    };
    let mut row = Vec::new();
    for r in damage {
        // Quarter turns walk destination columns: each is one source row.
        let (outer, count, inner, length) =
            if rotated { (r.x, r.width, r.y, r.height) } else { (r.y, r.height, r.x, r.width) };
        for line in outer..outer + count {
            if stop.load(Ordering::Acquire) {
                return Err(Fault::Closed("stopped"));
            }
            let coords = |i| if rotated { (line, i) } else { (i, line) };
            let (dx, dy) = coords(inner);
            let (first, by) = source(dx, dy);
            let (dx, dy) = coords(inner + length - 1);
            let (last, _) = source(dx, dy);
            let left = first.min(last).max(0);
            let right = (first.max(last) + 1).min(w);
            let valid = by >= 0 && by < h && right > left;
            if valid {
                let bytes = (right - left) as usize * 4;
                if bytes > row.len() {
                    row.try_reserve(bytes - row.len()).map_err(|_| memory("copy row allocation"))?;
                }
                row.resize(bytes, 0);
                let offset = layout.offset() + by as u64 * u64::from(layout.stride()) + left as u64 * 4;
                #[cfg(feature = "ktest")]
                COPY_READS.fetch_add(1, Ordering::Relaxed);
                if file.read_at(offset, &mut row).map_err(|_| bad())? != bytes {
                    return Err(bad());
                }
            }
            for i in inner..inner + length {
                let (dx, dy) = coords(i);
                let (bx, _) = source(dx, dy);
                let pixel = if valid && bx >= left && bx < right {
                    let at = (bx - left) as usize * 4;
                    {
                        let pixel = u32::from_le_bytes(row[at..at + 4].try_into().unwrap());
                        if !alpha {
                            pixel & 0xff_ffff
                        } else if layout.format() == t::WlShmFormat::Xrgb8888 as u32 {
                            pixel | 0xff00_0000
                        } else {
                            pixel
                        }
                    }
                } else {
                    0
                };
                target.set_pixel(dx, dy, pixel);
            }
        }
    }
    Ok(())
}

#[cfg(feature = "ktest")]
fn copy_pixels(
    a: &Attached,
    geometry: Rect,
    scale: i32,
    transform: t::WlOutputTransform,
    damage: &[Rect],
    target: &mut lumen_gfx::Surface,
    stop: &core::sync::atomic::AtomicBool,
) -> Result<()> {
    copy_pixels_inner(false, a, geometry, scale, transform, damage, target, stop)
}

#[cfg(feature = "ktest")]
static COPY_READS: AtomicUsize = AtomicUsize::new(0);

pub(super) fn run(
    hub: Arc<Hub>,
    socket: Arc<dyn SockOps>,
    counters: Arc<Counters>,
    pid: i32,
    uid: u32,
    accepted_keys: u64,
) {
    let comm = crate::linux::process::lookup(pid as u32)
        .and_then(|p| crate::linux::process::try_process_comm(&p).ok())
        .unwrap_or_default();
    let comm = core::str::from_utf8(&comm).unwrap_or("?").trim_end();
    let comm = lumen_trace::ThreadName::new(comm);
    log::info!(target: "wayland", "client pid {pid} ({comm}) connected");
    let mut client = Client::new(hub, socket, counters, pid, uid, accepted_keys);
    let fault = client.run_loop();
    let reason = client.finish(fault);
    drop(client);
    log::info!(target: "wayland", "client pid {pid} disconnected: {}", EscapedField(&reason));
}

fn disconnected_answer() -> crate::ui::Answer {
    crate::ui::Answer::Ran(lumen_ui::Served::Failed(String::from("client disconnected")))
}

#[cfg(feature = "ktest")]
#[path = "tests.rs"]
mod tests;
