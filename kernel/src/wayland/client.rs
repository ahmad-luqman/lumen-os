//! A connection's protocol objects, copied shm pixels and present callbacks.
use super::{Counters, Hub};
use crate::{
    desktop::{Focus, WaitSet, WindowEvent, WindowHandle},
    linux::{errno, net},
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

type Result<T> = core::result::Result<T, Fault>;
#[derive(Debug)]
enum Fault {
    Wire(WireError),
    Protocol(ProtocolError),
    Encode(EncodeError),
    Closed(&'static str),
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

fn error(interface: &'static str, object_id: u32, code: u32, message: impl Into<String>) -> Fault {
    Fault::Protocol(ProtocolError { interface, object_id, code, message: message.into() })
}
fn memory(why: impl Into<String>) -> Fault {
    error("wl_display", 1, 2, why)
}
fn string(s: &str) -> A<InFlightFile> {
    A::String(Some(s.as_bytes().to_vec()))
}

/// One received descriptor slot; clones of its pool share the same charged token.
struct Received {
    file: Option<InFlightFile>,
    held: Arc<AtomicUsize>,
}
impl Drop for Received {
    fn drop(&mut self) {
        self.held.fetch_sub(1, Ordering::AcqRel);
    }
}
struct Pool {
    file: Rc<Received>,
    size: u64,
}
struct Buffer {
    file: Rc<Received>,
    layout: BufferLayout,
}
#[derive(Clone)]
struct Attached {
    id: u32,
    buffer: Rc<Buffer>,
    x: i32,
    y: i32,
}
struct Mapped {
    handle: WindowHandle,
    bytes: usize,
    counters: Arc<Counters>,
}
impl Drop for Mapped {
    fn drop(&mut self) {
        self.counters.windows.fetch_sub(1, Ordering::AcqRel);
        self.counters.memory.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}

struct Surface {
    xdg: Option<u32>,
    top: Option<u32>,
    popup: Option<u32>,
    title: String,
    app_id: String,
    node: lumen_ui::NodeId,
    mapped: Option<Mapped>,
    pending_attach: Option<Option<Attached>>,
    current: Option<Attached>,
    damage: Region,
    buffer_damage: Region,
    scale: i32,
    transform: t::WlOutputTransform,
    geometry: Option<Rect>,
    configured: bool,
    acked: bool,
    configure_pending: bool,
    focused: bool,
    callbacks: Vec<u32>,
    waiting: Vec<(u32, u64)>,
    commits: u64,
    frames: u64,
}
impl Surface {
    fn new() -> Self {
        Self {
            xdg: None,
            top: None,
            popup: None,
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
            waiting: Vec::new(),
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
enum State {
    Pool(Pool),
    Buffer(Rc<Buffer>),
    Surface(Box<Surface>),
    Xdg(u32),
    Top(u32),
    Popup(u32),
    Region(Region),
    Other,
}

const GLOBALS: [(&Interface, u32); 4] =
    [(&t::WL_COMPOSITOR, 4), (&t::WL_SHM, 1), (&t::XDG_WM_BASE, 5), (&t::WL_OUTPUT, 4)];
struct Client {
    hub: Arc<Hub>,
    socket: Arc<dyn SockOps>,
    counters: Arc<Counters>,
    pid: i32,
    uid: u32,
    accepted_keys: u64,
    opens: usize,
    decoder: Decoder<Rc<Received>>,
    encoder: Encoder<InFlightFile>,
    states: BTreeMap<u32, State>,
    held: Arc<AtomicUsize>,
    set: WaitSet,
    serial: Serial,
    configures: VecDeque<(u32, u32)>,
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
        Self {
            hub,
            socket,
            counters,
            pid,
            uid,
            accepted_keys,
            opens: 0,
            decoder: Decoder::new(),
            encoder: Encoder::new(),
            states: BTreeMap::new(),
            held: Arc::new(AtomicUsize::new(0)),
            set: WaitSet::new(),
            serial: Serial::default(),
            configures: VecDeque::with_capacity(16),
        }
    }
    fn bind(&mut self, id: u32, interface: &'static Interface, version: u32, state: State) -> Result<()> {
        self.decoder.objects_mut().insert(id, interface, version)?;
        self.states.insert(id, state);
        Ok(())
    }
    fn child(&mut self, id: u32, interface: &'static Interface, parent: u32, state: State) -> Result<()> {
        self.decoder.objects_mut().insert_child(id, interface, parent)?;
        self.states.insert(id, state);
        Ok(())
    }
    fn event(&mut self, id: u32, opcode: u16, args: Vec<A<InFlightFile>>) -> Result<()> {
        self.encoder.event(self.decoder.objects(), id, opcode, args)?;
        Ok(())
    }
    fn delete(&mut self, id: u32) -> Result<()> {
        self.encoder.delete_id(self.decoder.objects_mut(), id)?;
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
            self.counters.objects.store(self.decoder.objects().len(), Ordering::Release);
        }
        Ok(())
    }
    fn flush(&mut self) -> Result<()> {
        let (bytes, rights) = self.encoder.batch();
        if bytes.is_empty() {
            return Ok(());
        }
        let mut io = SendIo::kernel(bytes, true);
        io.flags = net::MSG_NOSIGNAL;
        for fd in rights {
            io.rights.push(fd.kernel_clone().map_err(|_| Fault::Closed("send failed"))?);
        }
        let count = rights.len();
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
            Err(_) => Err(Fault::Closed("hangup")),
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
                    return Err(error("wl_shm", id, 1, format!("invalid size ({size})")));
                }
                if fd.file.as_ref().is_none_or(|f| !f.file().inode().stat().is_ok_and(|s| s.size >= size as u64)) {
                    return Err(error("wl_shm", id, 2, "invalid fd"));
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
                    return Err(error("wl_shm_pool", id, 2, "shrinking pool invalid"));
                }
                pool.size = size as u64;
            }
            ("xdg_wm_base", "get_xdg_surface") => {
                let sid = m.object(1)?.ok_or(WireError::InvalidObject(0))?;
                let xdg = m.new_id(0)?;
                self.with_surface(sid, |c, s| {
                    if s.xdg.is_some() {
                        return Err(error("xdg_wm_base", id, 0, "surface already has a role"));
                    }
                    if s.current.is_some() || s.pending_attach.as_ref().is_some_and(Option::is_some) {
                        return Err(error("xdg_wm_base", id, 4, "surface already has a buffer"));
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
            (_, "destroy" | "release") => {
                self.delete(id)?;
            }
            ("xdg_positioner", _) | ("xdg_wm_base", "pong") => {}
            _ => return Err(WireError::InvalidMethod { object: m.object, opcode: m.opcode }.into()),
        }
        Ok(())
    }
    fn registry(&mut self, m: &Message<Rc<Received>>) -> Result<()> {
        let name = m.uint(0)?;
        let requested = core::str::from_utf8(m.string(1)?.unwrap_or(b"")).unwrap_or("?");
        let version = m.uint(2)?;
        let err = |text| error("wl_registry", m.object.id, 0, text);
        let Some(&(interface, offered)) = name.checked_sub(1).and_then(|n| GLOBALS.get(n as usize)) else {
            return Err(err(format!("invalid global {requested} ({name})")));
        };
        if requested != interface.name {
            return Err(err(format!(
                "invalid interface for global {name}: have {}, wanted {requested}",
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
            self.event(id, 0, vec![A::Uint(0)])?;
            self.event(id, 0, vec![A::Uint(1)])?;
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
            self.event(id, 1, vec![A::Uint(3), A::Int(w as i32), A::Int(h as i32), A::Int(60000)])?;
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
        Ok(())
    }
    fn with_surface(&mut self, id: u32, f: impl FnOnce(&mut Self, &mut Surface) -> Result<()>) -> Result<()> {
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
                for callback in s.callbacks.drain(..).chain(s.waiting.drain(..).map(|(id, _)| id)) {
                    self.delete(callback)?;
                }
                self.delete(id)?;
            }
            "attach" => {
                let attached = if let Some(buffer_id) = m.object(0)? {
                    let Some(State::Buffer(buffer)) = self.states.get(&buffer_id) else {
                        return Err(WireError::InvalidObject(buffer_id).into());
                    };
                    Some(Attached { id: buffer_id, buffer: buffer.clone(), x: m.int(1)?, y: m.int(2)? })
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
            "commit" => self.commit(id, s)?,
            _ => return Err(WireError::InvalidMethod { object: m.object, opcode: m.opcode }.into()),
        }
        Ok(())
    }
    fn xdg_request(&mut self, sid: u32, s: &mut Surface, m: &Message<Rc<Received>>) -> Result<()> {
        let id = m.object.id;
        match (m.object.interface.name, m.spec.name) {
            ("xdg_surface", "get_toplevel") => {
                if s.top.is_some() || s.popup.is_some() {
                    return Err(error("xdg_surface", id, 2, "surface already constructed"));
                }
                let new = m.new_id(0)?;
                self.child(new, &t::XDG_TOPLEVEL, id, State::Top(sid))?;
                s.top = Some(new);
            }
            ("xdg_surface", "get_popup") => {
                if s.top.is_some() || s.popup.is_some() {
                    return Err(error("xdg_surface", id, 2, "surface already constructed"));
                }
                let new = m.new_id(0)?;
                self.child(new, &t::XDG_POPUP, id, State::Popup(sid))?;
                s.popup = Some(new);
                self.configure(s)?;
                self.event(new, 1, vec![])?;
            }
            ("xdg_surface", "ack_configure") => {
                let serial = m.uint(0)?;
                let Some(at) = self.configures.iter().position(|&(n, x)| n == serial && x == id) else {
                    return Err(error("xdg_surface", id, 4, "invalid configure serial"));
                };
                let mut i = 0;
                self.configures.retain(|&(_, x)| {
                    let keep = x != id || i > at;
                    i += 1;
                    keep
                });
                s.acked = true;
                if s.configure_pending {
                    self.configure(s)?;
                }
            }
            ("xdg_surface", "set_window_geometry") => {
                let r = rect(m)?;
                if r.width <= 0 || r.height <= 0 {
                    return Err(error("xdg_surface", id, 5, "invalid window geometry size"));
                }
                s.geometry = Some(r);
            }
            ("xdg_toplevel", "set_title" | "set_app_id") => {
                let text = core::str::from_utf8(m.string(0)?.unwrap_or(b""))
                    .map_err(|_| WireError::InvalidArguments { object: m.object, request: m.spec.name })?
                    .to_string();
                if m.spec.name == "set_title" {
                    s.title = text;
                } else {
                    s.app_id = text;
                }
                if let Some(mapped) = &s.mapped {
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
                s.mapped = None;
                if s.top == Some(id) {
                    s.top = None;
                }
                if s.popup == Some(id) {
                    s.popup = None;
                }
                if s.xdg == Some(id) {
                    if s.top.is_some() || s.popup.is_some() {
                        return Err(error("xdg_surface", id, 6, "role object must be destroyed first"));
                    }
                    s.xdg = None;
                    self.configures.retain(|&(_, x)| x != id);
                }
                self.delete(id)?;
            }
            ("xdg_toplevel", _) => {
                if s.configured {
                    self.configure(s)?;
                }
            }
            ("xdg_popup", "grab" | "reposition") => {
                self.configure(s)?;
                if let Some(p) = s.popup {
                    self.event(p, 1, vec![])?;
                }
            }
            _ => return Err(WireError::InvalidMethod { object: m.object, opcode: m.opcode }.into()),
        }
        Ok(())
    }
    fn configure(&mut self, s: &mut Surface) -> Result<()> {
        let Some(xdg) = s.xdg else { return Ok(()) };
        if self.configures.len() == 16 {
            s.configure_pending = true;
            return Ok(());
        }
        if let Some(top) = s.top {
            if !s.configured && self.decoder.objects().get(top).is_some_and(|o| o.version >= 5) {
                self.event(top, 3, vec![A::Array(4u32.to_le_bytes().to_vec())])?;
            }
            let states = if s.focused { 4u32.to_le_bytes().to_vec() } else { vec![] };
            self.event(top, 0, vec![A::Int(0), A::Int(0), A::Array(states)])?;
        } else if let Some(popup) = s.popup {
            self.event(popup, 0, vec![A::Int(0), A::Int(0), A::Int(1), A::Int(1)])?;
        } else {
            return Ok(());
        }
        let serial = self.serial.next_serial();
        self.event(xdg, 0, vec![A::Uint(serial)])?;
        self.configures.push_back((serial, xdg));
        s.configured = true;
        s.configure_pending = false;
        Ok(())
    }
    fn commit(&mut self, sid: u32, s: &mut Surface) -> Result<()> {
        let attaching = s.pending_attach.is_some();
        let null = s.pending_attach.as_ref().is_some_and(Option::is_none);
        if let Some(next) = s.pending_attach.take() {
            s.current = next;
        }
        if null {
            s.mapped = None;
            for (callback, _) in s.waiting.drain(..) {
                self.delete(callback)?;
            }
            s.focused = false;
            s.configured = false;
            s.acked = false;
            s.configure_pending = false;
            if let Some(x) = s.xdg {
                self.configures.retain(|&(_, id)| id != x);
            }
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
        if let Some(xdg) = s.xdg {
            if !s.acked {
                return Err(error("xdg_surface", xdg, 3, "buffer committed before configure acknowledged"));
            }
        } else {
            return Ok(());
        }
        if s.top.is_none() {
            return Ok(());
        }
        let full = transform::to_surface(Rect::new(0, 0, size.0, size.1), s.transform, s.scale, size)
            .map_err(|e| e.protocol_error(sid))?;
        let geometry = s.geometry.unwrap_or(full).clip((full.width, full.height));
        let (w, h) = (geometry.width as u32, geometry.height as u32);
        let (sw, sh) = self.hub.desktop.screen_size().ok_or_else(|| memory("no desktop"))?;
        if w == 0 || h == 0 || w > sw || h > sh {
            return Err(memory("window is larger than the screen"));
        }
        let bytes = (w as usize)
            .checked_mul(h as usize)
            .and_then(|n| n.checked_mul(8))
            .ok_or_else(|| memory("surface size overflow"))?;
        let first = s.mapped.is_none();
        let resized = s.mapped.as_mut().is_some_and(|m| {
            let surface = m.handle.surface_mut();
            (surface.width(), surface.height()) != (w, h)
        });
        if first {
            if self.opens >= 1024 {
                return Err(memory("too many window opens"));
            }
            self.hub.charge(self.uid, &self.counters, None, bytes).map_err(memory)?;
            let focus = if self.opens == 0 && self.accepted_keys == self.hub.desktop.key_generation() {
                Focus::Take
            } else {
                Focus::Keep
            };
            let handle =
                match self.hub.desktop.open_window_in_since(&self.set, s.title(), (w, h), focus, self.accepted_keys) {
                    Ok(h) => h,
                    Err(e) => {
                        self.counters.windows.fetch_sub(1, Ordering::AcqRel);
                        self.counters.memory.fetch_sub(bytes, Ordering::AcqRel);
                        return Err(memory(e.to_string()));
                    }
                };
            log::info!(target: "wayland", "client pid {}: window {} opened ({})", self.pid, handle.id(), LogText(s.title()));
            s.mapped = Some(Mapped { handle, bytes, counters: self.counters.clone() });
            self.opens += 1;
        } else if resized {
            let mapped = s.mapped.as_mut().ok_or_else(|| memory("window missing"))?;
            // Keep the old reservation until resize succeeds. Otherwise a
            // failed shrink could restore bytes another client has consumed.
            let reserved = bytes.max(mapped.bytes);
            self.hub.charge(self.uid, &self.counters, Some(mapped.bytes), reserved).map_err(memory)?;
            if let Err(e) = mapped.handle.resize(w, h) {
                self.counters.memory.fetch_sub(reserved - mapped.bytes, Ordering::AcqRel);
                return Err(memory(e.to_string()));
            }
            self.counters.memory.fetch_sub(reserved - bytes, Ordering::AcqRel);
            mapped.bytes = bytes;
        }
        let mut damage = Region::new((w as i32, h as i32));
        if first || resized {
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
                    r.x.saturating_add(attached.x).saturating_sub(geometry.x),
                    r.y.saturating_add(attached.y).saturating_sub(geometry.y),
                    r.width,
                    r.height,
                ));
            }
        }
        let mapped = s.mapped.as_mut().ok_or_else(|| memory("window missing"))?;
        copy_pixels(&attached, geometry, s.scale, s.transform, damage.rectangles(), mapped.handle.surface_mut())?;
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
        // A destroyed buffer's id may already name a different object. The
        // attachment retains its pixels, but must not release the reused id.
        if attaching
            && matches!(self.states.get(&attached.id), Some(State::Buffer(b)) if Rc::ptr_eq(b, &attached.buffer))
        {
            self.event(attached.id, 0, vec![])?;
        }
        s.commits = s.commits.wrapping_add(1);
        self.counters.commits.fetch_add(1, Ordering::AcqRel);
        s.publish(self.pid);
        Ok(())
    }
    fn service(&mut self) -> Result<()> {
        let surfaces: Vec<_> =
            self.states.iter().filter_map(|(&id, s)| matches!(s, State::Surface(_)).then_some(id)).collect();
        for sid in surfaces {
            self.with_surface(sid, |c, s| {
                while let Some(event) = s.mapped.as_mut().and_then(|m| m.handle.next_event()) {
                    match event {
                        WindowEvent::FocusGained | WindowEvent::FocusLost => {
                            s.focused = matches!(event, WindowEvent::FocusGained);
                            c.configure(s)?;
                        }
                        WindowEvent::Close => {
                            if let Some(top) = s.top {
                                c.event(top, 1, vec![])?;
                            }
                        }
                        WindowEvent::Request(request) => {
                            if let Ok(started) = request.start() {
                                use lumen_ui::{Action, InvokeError, Role, Served};
                                let served = if started.node() != s.node.get() {
                                    Served::Error(InvokeError::NoNode)
                                } else if *started.action() == Action::Focus {
                                    if let Some(mapped) = &s.mapped {
                                        c.hub.desktop.focus(mapped.handle.id());
                                    }
                                    s.focused = true;
                                    s.publish(c.pid);
                                    let node = s.mapped.as_ref().and_then(|m| m.handle.published_node(s.node.get()));
                                    match node {
                                        Some((depth, node)) => Served::Row { depth, node },
                                        None => Served::Error(InvokeError::NoNode),
                                    }
                                } else {
                                    Served::Error(InvokeError::NotAllowed(Role::Surface, started.action().kind()))
                                };
                                started.finish(crate::ui::Answer::Ran(served));
                            }
                        }
                        _ => {}
                    }
                }
                if s.configure_pending && c.configures.len() < 16 {
                    c.configure(s)?;
                }
                let presented = s.mapped.as_ref().map_or(0, |m| m.handle.presented());
                let mut i = 0;
                while i < s.waiting.len() {
                    if s.waiting[i].1 <= presented {
                        let (callback, _) = s.waiting.remove(i);
                        c.done(callback, (crate::time::now_ns() / 1_000_000) as u32)?;
                        s.frames = s.frames.wrapping_add(1);
                        c.counters.frames.fetch_add(1, Ordering::AcqRel);
                    } else {
                        i += 1;
                    }
                }
                s.publish(c.pid);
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
                        if let Err(e) = self.receive(&buf[..received.bytes], received.rights) {
                            return e;
                        }
                    }
                    Err(errno::EAGAIN) => break,
                    Err(_) => return Fault::Closed("hangup"),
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
    fn finish(&mut self, fault: Fault) -> String {
        let protocol = match &fault {
            Fault::Wire(e) => e.protocol_error(),
            Fault::Protocol(e) => Some(e.clone()),
            _ => None,
        };
        let mut reason = match &fault {
            Fault::Wire(e) => e.close_reason().unwrap_or("protocol error").to_string(),
            Fault::Protocol(_) => String::from("protocol error"),
            Fault::Encode(EncodeError::Backlog) => {
                super::warn_once(format_args!("client pid {} is not reading: dropped", self.pid));
                String::from("not reading")
            }
            Fault::Encode(e) => {
                log::error!(target: "wayland", "client pid {}: encoder bug: {e:?}", self.pid);
                String::from("encoder bug")
            }
            Fault::Closed(reason) => (*reason).to_string(),
        };
        if let Some(e) = protocol {
            reason = format!("protocol error on {}#{}: {} {}", e.interface, e.object_id, e.code, e.message);
            if let Err(encode) = self.event(1, 0, vec![A::Object(e.object_id), A::Uint(e.code), string(&e.message)]) {
                match encode {
                    Fault::Encode(EncodeError::Backlog) => {
                        super::warn_once(format_args!("client pid {} is not reading: dropped", self.pid));
                        reason = String::from("not reading");
                    }
                    other => {
                        log::error!(target: "wayland", "client pid {}: error event: {other:?}",self.pid);
                    }
                }
            }
        }
        let _ = self.flush();
        super::close(&*self.socket);
        self.states.clear();
        if self.hub.stop.load(Ordering::Acquire) {
            reason = String::from("stopped");
        }
        reason
    }
}

/// A single bounded log field, with terminal and Unicode controls escaped.
struct LogText<'a>(&'a str);
impl core::fmt::Display for LogText<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let text = lumen_app_api::text::prefix(self.0, 256);
        for c in text.chars() {
            if c.is_control()
                || matches!(c, '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{2069}' | '\u{feff}')
            {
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

/// Copy exactly the damaged destination pixels, after all bounds and budgets pass.
fn copy_pixels(
    a: &Attached,
    geometry: Rect,
    scale: i32,
    transform: t::WlOutputTransform,
    damage: &[Rect],
    target: &mut lumen_gfx::Surface,
) -> Result<()> {
    let layout = a.buffer.layout;
    let bad = || error("wl_buffer", a.id, 2, "error accessing SHM buffer");
    let file = a.buffer.file.file.as_ref().ok_or_else(bad)?.file();
    let (w, h) = (layout.width() as i64, layout.height() as i64);
    // A row buffer never exceeds the already-checked window size.
    let mut row = vec![0u8; target.width() as usize * 4];
    for r in damage {
        for dy in r.y..r.y + r.height {
            let y = (i64::from(dy) + i64::from(geometry.y) - i64::from(a.y)) * i64::from(scale);
            let x = (i64::from(r.x) + i64::from(geometry.x) - i64::from(a.x)) * i64::from(scale);
            if transform == t::WlOutputTransform::Normal
                && scale == 1
                && x >= 0
                && y >= 0
                && x + i64::from(r.width) <= w
                && y < h
            {
                let offset = layout.offset() + y as u64 * u64::from(layout.stride()) + x as u64 * 4;
                let dst = &mut row[..r.width as usize * 4];
                if file.read_at(offset, dst).map_err(|_| bad())? != dst.len() {
                    return Err(bad());
                }
                for (pixel, bytes) in target.row_mut(dy as u32)[r.x as usize..(r.x + r.width) as usize]
                    .iter_mut()
                    .zip(dst.as_chunks::<4>().0)
                {
                    *pixel = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) & 0xff_ffff;
                }
                continue;
            }
            for dx in r.x..r.x + r.width {
                let x = (i64::from(dx) + i64::from(geometry.x) - i64::from(a.x)) * i64::from(scale);
                use t::WlOutputTransform as T;
                let (bx, by) = match transform {
                    T::Normal => (x, y),
                    T::Value90 => (y, h - 1 - x),
                    T::Value180 => (w - 1 - x, h - 1 - y),
                    T::Value270 => (w - 1 - y, x),
                    T::Flipped => (w - 1 - x, y),
                    T::Flipped90 => (y, x),
                    T::Flipped180 => (x, h - 1 - y),
                    T::Flipped270 => (w - 1 - y, h - 1 - x),
                };
                let mut pixel = [0u8; 4];
                if bx >= 0 && by >= 0 && bx < w && by < h {
                    let offset = layout.offset() + by as u64 * u64::from(layout.stride()) + bx as u64 * 4;
                    if file.read_at(offset, &mut pixel).map_err(|_| bad())? != 4 {
                        return Err(bad());
                    }
                }
                target.set_pixel(dx, dy, u32::from_le_bytes(pixel) & 0xff_ffff);
            }
        }
    }
    Ok(())
}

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
    log::info!(target: "wayland", "client pid {pid} disconnected: {}", LogText(&reason));
}

#[cfg(feature = "ktest")]
#[path = "tests.rs"]
mod tests;
