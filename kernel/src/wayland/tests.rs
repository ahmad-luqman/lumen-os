//! Exercise the server's own dispatcher and resource paths on an isolated desktop.
use super::*;
use crate::{desktop::Desktop, kassert, kassert_eq, net::sock::SockKind};

struct Rig {
    client: Client,
    peer: Arc<dyn SockOps>,
    next: u32,
}
impl Rig {
    fn new(hub: Arc<Hub>, uid: u32) -> core::result::Result<Self, &'static str> {
        let (socket, peer) = crate::net::unix::create_socketpair(SockKind::Stream, 0).map_err(|_| "socketpair")?;
        let counters = Arc::new(Counters::default());
        hub.reserve(uid as i32, uid, socket.clone(), counters.clone())?;
        let mut r = Self { client: Client::new(hub, socket, counters, uid as i32, uid, 0), peer, next: 6 };
        r.send(1, 1, &[2]).map_err(|_| "registry")?;
        for (name, interface, version, id) in
            [(1u32, "wl_compositor", 4u32, 3u32), (2, "wl_shm", 1, 4), (3, "xdg_wm_base", 5, 5)]
        {
            let mut body = name.to_le_bytes().to_vec();
            body.extend_from_slice(&((interface.len() + 1) as u32).to_le_bytes());
            body.extend_from_slice(interface.as_bytes());
            body.push(0);
            while body.len() % 4 != 0 {
                body.push(0);
            }
            body.extend_from_slice(&version.to_le_bytes());
            body.extend_from_slice(&id.to_le_bytes());
            r.raw(2, 0, body, vec![]).map_err(|_| "bind")?;
        }
        r.clear();
        Ok(r)
    }
    fn id(&mut self) -> u32 {
        let id = self.next;
        self.next += 1;
        id
    }
    fn raw(&mut self, id: u32, opcode: u16, body: Vec<u8>, fds: Vec<InFlightFile>) -> Result<()> {
        let mut bytes = id.to_le_bytes().to_vec();
        bytes.extend_from_slice(&(((body.len() as u32 + 8) << 16) | u32::from(opcode)).to_le_bytes());
        bytes.extend_from_slice(&body);
        self.client.receive(&bytes, fds)
    }
    fn send(&mut self, id: u32, op: u16, words: &[u32]) -> Result<()> {
        self.raw(id, op, words.iter().flat_map(|w| w.to_le_bytes()).collect(), vec![])
    }
    fn clear(&mut self) {
        let (b, f) = self.client.encoder.batch();
        let (b, f) = (b.len(), f.len());
        assert!(self.client.encoder.consume_sent(b, f));
    }
    fn events(&self) -> Vec<(u32, u16)> {
        let mut bytes = self.client.encoder.batch().0;
        let mut out = Vec::new();
        while bytes.len() >= 8 {
            let id = u32::from_le_bytes(bytes[..4].try_into().unwrap());
            let word = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
            let size = (word >> 16) as usize;
            out.push((id, word as u16));
            bytes = &bytes[size..];
        }
        out
    }
    fn surface(&mut self) -> Result<(u32, u32, u32)> {
        let surface = self.id();
        self.send(3, 0, &[surface])?;
        let xdg = self.id();
        self.send(5, 2, &[xdg, surface])?;
        let top = self.id();
        self.send(xdg, 1, &[top])?;
        self.send(surface, 6, &[])?;
        let serial = self.client.configures.back().unwrap().0;
        self.send(xdg, 4, &[serial])?;
        Ok((surface, xdg, top))
    }
    fn buffer(&mut self, w: u32, h: u32) -> Result<(u32, u32, Arc<dyn lumen_vfs::VfsInode>)> {
        let inode = crate::vfs::tmpfs::new_memfd(b"wayland-test", crate::vfs::tmpfs::MemfdSealing::AllowSealing)
            .map_err(|_| memory("memfd"))?;
        inode.truncate(u64::from(w) * u64::from(h) * 4).map_err(|_| memory("truncate"))?;
        let file = crate::linux::process::KernelFile::new_memfd(inode.clone()).map_err(|_| memory("file"))?;
        let pool = self.id();
        self.raw(
            4,
            0,
            [pool, w * h * 4].iter().flat_map(|w| w.to_le_bytes()).collect(),
            vec![InFlightFile::from_kernel(file)],
        )?;
        let buffer = self.id();
        self.send(pool, 0, &[buffer, 0, w, h, w * 4, 1])?;
        Ok((pool, buffer, inode))
    }
    fn map(&mut self) -> Result<(u32, u32, u32)> {
        let (s, _, top) = self.surface()?;
        let (_, buffer, _) = self.buffer(4, 4)?;
        self.send(s, 1, &[buffer, 0, 0])?;
        let callback = self.id();
        self.send(s, 3, &[callback])?;
        self.send(s, 6, &[])?;
        Ok((s, top, callback))
    }
    fn window(&self, s: u32) -> &WindowHandle {
        let State::Surface(surface) = self.client.states.get(&s).unwrap() else { panic!("surface") };
        &surface.mapped.as_ref().unwrap().handle
    }
}
impl Drop for Rig {
    fn drop(&mut self) {
        super::super::close(&*self.client.socket);
        super::super::close(&*self.peer);
    }
}

crate::ktest!(
    fn wayland_refuses_fifth_client_of_a_uid() {
        let hub = Hub::new(Desktop::without_screen());
        let mut clients = Vec::new();
        for _ in 0..4 {
            clients.push(Rig::new(hub.clone(), 1000)?);
        }
        let (socket, peer) = crate::net::unix::create_socketpair(SockKind::Stream, 0).map_err(|_| "pair")?;
        let got = hub.reserve(7, 1000, socket.clone(), Arc::new(Counters::default()));
        super::super::close(&*socket);
        super::super::close(&*peer);
        kassert_eq!(got, Err("four clients for this uid"));
        kassert_eq!(hub.clients.lock().len(), 4);
        Ok(())
    }
);

crate::ktest!(
    fn wayland_refuses_ninth_client() {
        let hub = Hub::new(Desktop::without_screen());
        let mut clients = Vec::new();
        for i in 0..8 {
            clients.push(Rig::new(hub.clone(), 1000 + i % 3)?);
        }
        let (socket, peer) = crate::net::unix::create_socketpair(SockKind::Stream, 0).map_err(|_| "pair")?;
        let got = hub.reserve(9, 1002, socket.clone(), Arc::new(Counters::default()));
        super::super::close(&*socket);
        super::super::close(&*peer);
        kassert_eq!(got, Err("eight clients already connected"));
        kassert_eq!(hub.clients.lock().len(), 8);
        Ok(())
    }
);

crate::ktest!(
    fn wayland_window_caps_per_uid_and_in_all() {
        let hub = Hub::new(Desktop::without_screen());
        let mut clients = Vec::new();
        for uid in [1, 1, 1, 2, 2, 3] {
            clients.push(Rig::new(hub.clone(), uid)?);
        }
        for i in [0, 1, 3, 4] {
            for _ in 0..4 {
                clients[i].map().map_err(|_| "map within cap")?;
            }
        }
        kassert!(
            matches!(clients[0].map(),Err(Fault::Protocol(e)) if e.code==2 && e.message=="too many Wayland windows")
        );
        kassert!(
            matches!(clients[2].map(),Err(Fault::Protocol(e)) if e.code==2 && e.message=="too many Wayland windows")
        );
        kassert!(
            matches!(clients[5].map(),Err(Fault::Protocol(e)) if e.code==2 && e.message=="too many Wayland windows")
        );
        kassert_eq!(hub.clients.lock().iter().map(|s| s.counters.windows.load(Ordering::Acquire)).sum::<usize>(), 16);
        // Free another uid's four: uid 1 still cannot exceed eight.
        clients[4].client.states.clear();
        kassert!(
            matches!(clients[2].map(),Err(Fault::Protocol(e)) if e.code==2 && e.message=="too many Wayland windows")
        );
        clients[5].map().map_err(|_| "freed global slot")?;
        clients[5].client.opens = 1024;
        kassert!(matches!(clients[5].map(),Err(Fault::Protocol(e)) if e.code==2 && e.message=="too many window opens"));
        Ok(())
    }
);

crate::ktest!(
    fn wayland_surface_memory_counts_both_surfaces() {
        let hub = Hub::new(Desktop::without_screen());
        let mut a = Rig::new(hub.clone(), 1)?;
        let b = Rig::new(hub.clone(), 1)?;
        let c = Rig::new(hub.clone(), 2)?;
        let d = Rig::new(hub.clone(), 3)?;
        let (sid, _, _) = a.map().map_err(|_| "map")?;
        kassert_eq!(a.client.counters.memory.load(Ordering::Acquire), 4 * 4 * 4 * 2);
        a.client.states.remove(&sid);
        kassert_eq!(a.client.counters.memory.load(Ordering::Acquire), 0);
        let mib = 1024 * 1024;
        hub.charge(1, &a.client.counters, None, 32 * mib)?;
        kassert!(hub.charge(1, &b.client.counters, None, 8).is_err());
        hub.charge(2, &c.client.counters, None, 32 * mib)?;
        kassert!(hub.charge(3, &d.client.counters, None, 8).is_err());
        kassert!(hub.charge(1, &a.client.counters, Some(32 * mib), 32 * mib + 8).is_err());
        hub.charge(1, &a.client.counters, Some(32 * mib), 16 * mib)?;
        hub.charge(3, &d.client.counters, None, 8)?;
        Ok(())
    }
);

crate::ktest!(
    fn wayland_configures_coalesce_at_sixteen() {
        let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
        let (sid, xdg, _) = r.surface().map_err(|_| "surface")?;
        r.clear();
        r.client
            .with_surface(sid, |c, s| {
                for i in 0..41 {
                    s.focused = i % 2 == 1;
                    c.configure(s)?;
                }
                Ok(())
            })
            .map_err(|_| "configure")?;
        kassert_eq!(r.client.configures.len(), 16);
        kassert_eq!(r.events().iter().filter(|&&(id, _)| id == xdg).count(), 16);
        let serial = r.client.configures.front().ok_or("serial")?.0;
        r.clear();
        r.send(xdg, 4, &[serial]).map_err(|_| "ack")?;
        kassert_eq!(r.client.configures.len(), 16);
        kassert_eq!(r.events().iter().filter(|&&(id, _)| id == xdg).count(), 1);
        // The newest (inactive) state, not the activated sixteenth send.
        let bytes = r.client.encoder.batch().0;
        kassert_eq!(u32::from_le_bytes(bytes[16..20].try_into().map_err(|_| "array length")?), 0);
        kassert!(matches!(r.send(xdg,4,&[serial]),Err(Fault::Protocol(e)) if e.code==4));
        Ok(())
    }
);

crate::ktest!(
    fn wayland_window_closes_on_disconnect() {
        let desktop = Desktop::without_screen();
        let mut r = Rig::new(Hub::new(desktop.clone()), 1)?;
        let (sid, _, _) = r.map().map_err(|_| "map")?;
        let window = r.window(sid).id();
        kassert!(desktop.is_open(window));
        kassert_eq!(r.client.finish(Fault::Closed("hangup")), String::from("hangup"));
        kassert!(!desktop.is_open(window));
        kassert_eq!(r.client.counters.windows.load(Ordering::Acquire), 0);
        Ok(())
    }
);

crate::ktest!(
    fn wayland_frame_done_only_after_present() {
        let desktop = Desktop::without_screen();
        let mut r = Rig::new(Hub::new(desktop.clone()), 1)?;
        let (sid, _, callback) = r.map().map_err(|_| "map")?;
        r.client.service().map_err(|_| "events")?;
        kassert!(!r.events().contains(&(callback, 0)));
        kassert!(desktop.minimize(r.window(sid).id()));
        desktop.present_for_test();
        r.client.service().map_err(|_| "hidden events")?;
        kassert!(!r.events().contains(&(callback, 0)));
        desktop.focus(r.window(sid).id());
        desktop.present_for_test();
        r.client.service().map_err(|_| "presented events")?;
        kassert!(r.events().contains(&(callback, 0)));
        kassert!(r.client.decoder.objects().get(callback).is_none());
        kassert_eq!(r.client.counters.frames.load(Ordering::Acquire), 1);
        r.clear();
        let callback = r.id();
        r.send(sid, 3, &[callback]).map_err(|_| "frame")?;
        r.send(sid, 6, &[]).map_err(|_| "empty damage commit")?;
        r.client.service().map_err(|_| "events")?;
        kassert!(!r.events().contains(&(callback, 0)));
        desktop.present_for_test();
        r.client.service().map_err(|_| "events")?;
        kassert!(r.events().contains(&(callback, 0)));
        Ok(())
    }
);

crate::ktest!(
    fn wayland_short_pool_read_is_invalid_fd() {
        let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
        let (sid, _, _) = r.surface().map_err(|_| "surface")?;
        let (_, buffer, inode) = r.buffer(8, 8).map_err(|_| "buffer")?;
        r.send(sid, 1, &[buffer, 0, 0]).map_err(|_| "attach")?;
        inode.truncate(0).map_err(|_| "truncate")?;
        kassert!(
            matches!(r.send(sid,6,&[]),Err(Fault::Protocol(e)) if e.object_id==buffer && e.code==2 && e.message=="error accessing SHM buffer")
        );
        Ok(())
    }
);

crate::ktest!(
    fn wayland_backlog_drops_a_client_that_does_not_read() {
        let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
        let mut backlog = false;
        // The peer never reads; the real socket fills before the bounded encoder.
        for _ in 0..20000 {
            let id = r.id();
            match r.send(1, 0, &[id]) {
                Ok(()) => r.client.flush().map_err(|_| "flush")?,
                Err(Fault::Encode(EncodeError::Backlog)) => {
                    backlog = true;
                    break;
                }
                _ => return Err("unexpected sync failure"),
            }
        }
        kassert!(backlog);
        kassert_eq!(r.client.finish(Fault::Encode(EncodeError::Backlog)), String::from("not reading"));
        // Reading all queued bytes must eventually reach EOF, never EAGAIN.
        let mut buf = [0u8; 4096];
        loop {
            let done = r
                .peer
                .recv(&mut RecvIo { iov: UserIovec::from_kernel_output(&mut buf), flags: 0, nonblock: true })
                .map_err(|_| "peer was not closed")?;
            if done.bytes == 0 {
                break;
            }
        }
        Ok(())
    }
);

crate::ktest!(
    fn wayland_received_fds_are_released_on_disconnect() {
        let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
        let (sid, _, _) = r.surface().map_err(|_| "surface")?;
        let (pool, buffer, _) = r.buffer(8, 8).map_err(|_| "buffer")?;
        r.send(sid, 1, &[buffer, 0, 0]).map_err(|_| "attach")?;
        r.send(pool, 1, &[]).map_err(|_| "destroy pool")?;
        r.send(buffer, 0, &[]).map_err(|_| "destroy buffer")?;
        kassert_eq!(r.client.held.load(Ordering::Acquire), 1);
        let held = r.client.held.clone();
        let right = match &r.client.states[&sid] {
            State::Surface(s) => {
                s.pending_attach.as_ref().unwrap().as_ref().unwrap().buffer.file.file.as_ref().unwrap().downgrade()
            }
            _ => return Err("surface"),
        };
        r.client.finish(Fault::Closed("hangup"));
        kassert_eq!(held.load(Ordering::Acquire), 0);
        kassert!(right.upgrade().is_none());
        Ok(())
    }
);

crate::ktest!(
    fn wayland_destroyed_buffer_id_can_be_reused_before_commit() {
        let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
        let (sid, _, _) = r.surface().map_err(|_| "surface")?;
        let (pool, buffer, _) = r.buffer(8, 8).map_err(|_| "buffer")?;
        r.send(sid, 1, &[buffer, 0, 0]).map_err(|_| "attach")?;
        r.send(buffer, 0, &[]).map_err(|_| "destroy buffer")?;
        r.send(pool, 1, &[]).map_err(|_| "destroy pool")?;
        r.send(3, 1, &[buffer]).map_err(|_| "reuse id for a region")?;
        r.clear();
        r.send(sid, 6, &[]).map_err(|_| "commit retained pixels")?;
        kassert!(!r.events().iter().any(|&(id, _)| id == buffer));
        kassert_eq!(r.client.counters.windows.load(Ordering::Acquire), 1);
        kassert_eq!(r.client.held.load(Ordering::Acquire), 1);
        r.send(sid, 1, &[0, 0, 0]).map_err(|_| "null attach")?;
        r.send(sid, 6, &[]).map_err(|_| "unmap")?;
        kassert_eq!(r.client.held.load(Ordering::Acquire), 0);
        Ok(())
    }
);

crate::ktest!(
    fn wayland_stop_logs_stopped_for_every_client() {
        let hub = Hub::new(Desktop::without_screen());
        let listener = crate::net::unix::create_socket(SockKind::Stream, 0).map_err(|_| "listener")?;
        let mut peers = Vec::new();
        for pid in 30001..30004 {
            let (socket, peer) = crate::net::unix::create_socketpair(SockKind::Stream, 0).map_err(|_| "pair")?;
            let counters = Arc::new(Counters::default());
            hub.reserve(pid, 1, socket.clone(), counters.clone())?;
            let h = hub.clone();
            let thread = crate::sched::spawn("wayland-stop", move || super::run(h, socket, counters, pid, 1, 0))
                .map_err(|_| "thread")?;
            hub.clients.lock().last_mut().ok_or("slot")?.thread = Some(thread);
            peers.push(peer);
        }
        hub.skip_client_shutdown.store(true, Ordering::Release);
        let deadline = crate::time::now_ns() + 5_000_000_000;
        loop {
            if hub
                .clients
                .lock()
                .iter()
                .all(|s| s.wait.as_ref().is_some_and(|w| w.has_blocked_waiter(s.thread.as_ref().unwrap().thread())))
            {
                break;
            }
            kassert!(crate::time::now_ns() < deadline);
            crate::sched::yield_now();
        }
        super::super::stop_running(super::super::Running { hub: hub.clone(), listener, accept: None });
        for pid in 30001..30004 {
            kassert_eq!(crate::desktop::logged(&format!("client pid {pid} disconnected: stopped"))?, 1);
        }
        kassert!(hub.clients.lock().is_empty());
        for peer in peers {
            super::super::close(&*peer);
        }
        Ok(())
    }
);

crate::ktest!(
    fn wayland_pixels_apply_geometry_scale_transform_and_damage() {
        let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
        let (_, buffer, inode) = r.buffer(4, 4).map_err(|_| "buffer")?;
        let pixels: Vec<u8> = (1..=16u32).flat_map(|p| (p | 0x55000000).to_le_bytes()).collect();
        inode.write_at(0, &pixels).map_err(|_| "pixels")?;
        let buffer = match &r.client.states[&buffer] {
            State::Buffer(b) => b.clone(),
            _ => return Err("buffer"),
        };
        let attached = Attached { id: 9, buffer };
        // Hand-worked source coordinates at the four corners after nearest-pixel scaling.
        let expected = [
            [1, 3, 9, 11],
            [13, 5, 15, 7],
            [16, 14, 8, 6],
            [4, 12, 2, 10],
            [4, 2, 12, 10],
            [1, 9, 3, 11],
            [13, 15, 5, 7],
            [16, 8, 14, 6],
        ];
        for (transform, want) in expected.into_iter().enumerate() {
            let mut target = lumen_gfx::Surface::with_stride(2, 2, 2).ok_or("surface")?;
            copy_pixels(
                &attached,
                Rect::new(0, 0, 2, 2),
                2,
                transform::check_transform(transform as i32).map_err(|_| "transform")?,
                &[Rect::new(0, 0, 2, 2)],
                &mut target,
                &core::sync::atomic::AtomicBool::new(false),
            )
            .map_err(|_| "copy")?;
            kassert_eq!(
                [target.pixel(0, 0), target.pixel(1, 0), target.pixel(0, 1), target.pixel(1, 1)],
                want.map(Some)
            );
        }
        let mut target = lumen_gfx::Surface::with_stride(2, 2, 2).ok_or("surface")?;
        target.fill(99);
        copy_pixels(
            &attached,
            Rect::new(1, 1, 2, 2),
            1,
            t::WlOutputTransform::Normal,
            &[Rect::new(0, 0, 1, 1)],
            &mut target,
            &core::sync::atomic::AtomicBool::new(false),
        )
        .map_err(|_| "geometry")?;
        kassert_eq!(
            [target.pixel(0, 0), target.pixel(1, 0), target.pixel(0, 1), target.pixel(1, 1)],
            [Some(6), Some(99), Some(99), Some(99)]
        );
        copy_pixels(
            &attached,
            Rect::new(0, 0, 2, 2),
            i32::MAX,
            t::WlOutputTransform::Value270,
            &[Rect::new(0, 0, 2, 2)],
            &mut target,
            &core::sync::atomic::AtomicBool::new(false),
        )
        .map_err(|_| "clipped offsets")?;
        kassert_eq!(target.pixel(1, 1), Some(0));
        Ok(())
    }
);

crate::ktest!(
    fn wayland_regions_and_log_fields_are_bounded() {
        let mut region = Region::new((100, 100));
        region.add(Rect::new(0, 0, 10, 10));
        subtract(&mut region, Rect::new(2, 2, 6, 6));
        kassert_eq!(region.rectangles().len(), 4);
        kassert_eq!(region.rectangles().iter().map(|r| r.width * r.height).sum::<i32>(), 64);
        for i in 0..100 {
            region.add(Rect::new(i, 0, 1, 1));
        }
        kassert!(region.rectangles().len() <= 32);
        let raw = format!("hello\n\u{202e}{}", "é".repeat(300));
        let shown = format!("{}", EscapedField(&raw));
        kassert!(!shown.contains('\n') && !shown.contains('\u{202e}'));
        kassert!(shown.contains("\\u{a}") && shown.contains("\\u{202e}"));
        kassert!(shown.len() < 280);
        Ok(())
    }
);

impl Rig {
    fn request(&mut self, id: u32, opcode: u16, words: &[u32]) -> crate::ktest::TestResult {
        self.send(id, opcode, words).map_err(|_| "request failed")
    }
    fn text(&mut self, id: u32, opcode: u16, text: &str) -> Result<()> {
        self.raw(id, opcode, wire_string(text), vec![])
    }
    fn bare_top(&mut self) -> Result<(u32, u32, u32)> {
        let sid = self.id();
        self.send(3, 0, &[sid])?;
        let xdg = self.id();
        self.send(5, 2, &[xdg, sid])?;
        let top = self.id();
        self.send(xdg, 1, &[top])?;
        Ok((sid, xdg, top))
    }
    fn pixel(&mut self, sid: u32, x: i32, y: i32) -> Option<u32> {
        let State::Surface(s) = self.client.states.get_mut(&sid)? else { return None };
        s.mapped.as_mut()?.handle.surface_mut().pixel(x, y)
    }
    fn callback_time(&self, callback: u32) -> Option<u32> {
        let mut bytes = self.client.encoder.batch().0;
        while bytes.len() >= 8 {
            let id = u32::from_le_bytes(bytes[..4].try_into().ok()?);
            let word = u32::from_le_bytes(bytes[4..8].try_into().ok()?);
            if id == callback && word as u16 == 0 {
                return Some(u32::from_le_bytes(bytes[8..12].try_into().ok()?));
            }
            bytes = &bytes[(word >> 16) as usize..];
        }
        None
    }
    fn error_event(&mut self, fault: Fault) -> core::result::Result<(u32, u32, String), &'static str> {
        self.clear();
        self.client.finish(fault);
        let mut bytes = [0u8; 4096];
        let got = self
            .peer
            .recv(&mut RecvIo { iov: UserIovec::from_kernel_output(&mut bytes), flags: 0, nonblock: true })
            .map_err(|_| "error recv")?;
        if got.bytes < 24 {
            return Err("missing error event");
        }
        kassert_eq!(u32::from_le_bytes(bytes[..4].try_into().unwrap()), 1);
        kassert_eq!(u32::from_le_bytes(bytes[4..8].try_into().unwrap()) & 0xffff, 0);
        let object = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
        let code = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
        let n = u32::from_le_bytes(bytes[16..20].try_into().unwrap()) as usize;
        let text = core::str::from_utf8(&bytes[20..20 + n - 1]).map_err(|_| "utf8")?.to_string();
        Ok((object, code, text))
    }
}
fn wire_string(text: &str) -> Vec<u8> {
    let mut out = ((text.len() + 1) as u32).to_le_bytes().to_vec();
    out.extend_from_slice(text.as_bytes());
    out.push(0);
    while !out.len().is_multiple_of(4) {
        out.push(0);
    }
    out
}

crate::ktest!(
    fn wayland_initial_configure_and_size_hints() {
        for version in [1, 5] {
            let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
            r.client.delete(5).map_err(|_| "destroy binding")?;
            r.client.bind(5, &t::XDG_WM_BASE, version, State::Other).map_err(|_| "bind version")?;
            let (sid, xdg, top) = r.bare_top().map_err(|_| "top")?;
            r.request(sid, 1, &[0, 8, 0])?;
            r.clear();
            r.request(sid, 6, &[])?;
            let expected = if version == 5 { vec![(top, 3), (top, 0), (xdg, 0)] } else { vec![(top, 0), (xdg, 0)] };
            kassert_eq!(r.events(), expected);
            r.clear();
            for (op, words) in [(7, vec![8, 8]), (8, vec![4, 4]), (1, vec![0])] {
                r.request(top, op, &words)?;
            }
            kassert!(r.events().is_empty());
            for op in [9, 10, 12] {
                r.request(top, op, &[])?;
            }
            r.request(top, 11, &[0])?;
            kassert_eq!(r.events().len(), 8);
        }
        Ok(())
    }
);

crate::ktest!(
    fn wayland_released_pixels_offsets_and_surface_damage() {
        let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
        let (sid, xdg, _) = r.surface().map_err(|_| "surface")?;
        let (_, buffer, inode) = r.buffer(4, 4).map_err(|_| "buffer")?;
        inode.write_at(0, &(1..=16u32).flat_map(u32::to_le_bytes).collect::<Vec<_>>()).map_err(|_| "write")?;
        r.request(sid, 1, &[buffer, 8, 0])?;
        r.request(sid, 6, &[])?;
        kassert_eq!(r.pixel(sid, 0, 0), Some(1));
        kassert_eq!(r.pixel(sid, 3, 3), Some(16));
        r.clear();
        inode.write_at(0, &[99u32.to_le_bytes(); 16].concat()).map_err(|_| "rewrite")?;
        r.request(sid, 2, &[0, 0, 4, 4])?;
        r.request(sid, 6, &[])?;
        kassert_eq!(r.pixel(sid, 0, 0), Some(1));
        kassert!(!r.events().contains(&(buffer, 0)));
        // A geometry-only resize keeps the copied pixels, never reads the released pool.
        r.request(xdg, 3, &[0, 0, 2, 2])?;
        r.request(sid, 6, &[])?;
        kassert_eq!(r.pixel(sid, 0, 0), Some(1));
        r.request(xdg, 3, &[0, 0, 4, 4])?;
        r.request(sid, 6, &[])?;
        kassert_eq!(r.pixel(sid, 3, 3), Some(0));
        // New attach + surface damage is translated by window geometry; offset is ignored.
        r.request(xdg, 3, &[1, 1, 2, 2])?;
        r.request(sid, 1, &[buffer, 0, 0])?;
        r.request(sid, 6, &[])?;
        inode.write_at(0, &[42u32.to_le_bytes(); 16].concat()).map_err(|_| "rewrite")?;
        r.request(sid, 1, &[buffer, 8, 0])?;
        r.request(sid, 2, &[1, 1, 1, 1])?;
        r.request(sid, 6, &[])?;
        kassert_eq!(r.pixel(sid, 0, 0), Some(42));
        kassert_eq!(r.pixel(sid, 1, 1), Some(99));
        inode.write_at(0, &[77u32.to_le_bytes(); 16].concat()).map_err(|_| "rewrite")?;
        r.request(sid, 1, &[buffer, 8, 0])?;
        r.request(sid, 9, &[2, 2, 1, 1])?;
        r.request(sid, 6, &[])?;
        kassert_eq!(r.pixel(sid, 1, 1), Some(77));
        kassert_eq!(r.pixel(sid, 0, 0), Some(42));
        Ok(())
    }
);

crate::ktest!(
    fn wayland_geometry_origin_change_recopies_on_attach() {
        for geometry_only_commit in [false, true] {
            let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
            let (sid, xdg, _) = r.surface().map_err(|_| "surface")?;
            let (_, buffer, inode) = r.buffer(4, 4).map_err(|_| "buffer")?;
            inode.write_at(0, &(1..=16u32).flat_map(u32::to_le_bytes).collect::<Vec<_>>()).map_err(|_| "write")?;
            r.request(xdg, 3, &[0, 0, 2, 2])?;
            r.request(sid, 1, &[buffer, 0, 0])?;
            r.request(sid, 6, &[])?;
            kassert_eq!(r.pixel(sid, 0, 0), Some(1));
            kassert_eq!(r.pixel(sid, 1, 1), Some(6));
            r.clear();
            inode.write_at(0, &(101..=116u32).flat_map(u32::to_le_bytes).collect::<Vec<_>>()).map_err(|_| "rewrite")?;
            r.request(xdg, 3, &[1, 1, 2, 2])?;
            if geometry_only_commit {
                // A2: neither read released pixels nor forget the last copied geometry.
                COPY_READS.store(0, Ordering::Relaxed);
                r.request(sid, 6, &[])?;
                kassert_eq!(COPY_READS.load(Ordering::Relaxed), 0);
                kassert_eq!(r.pixel(sid, 0, 0), Some(1));
                kassert_eq!(r.pixel(sid, 1, 1), Some(6));
                kassert!(!r.events().contains(&(buffer, 0)));
            }
            // Kills the size-only-recopy mutant: the origin moved but the size did not.
            r.request(sid, 1, &[buffer, 0, 0])?;
            r.request(sid, 6, &[])?;
            kassert_eq!(r.pixel(sid, 0, 0), Some(106));
            kassert_eq!(r.pixel(sid, 1, 0), Some(107));
            kassert_eq!(r.pixel(sid, 0, 1), Some(110));
            kassert_eq!(r.pixel(sid, 1, 1), Some(111));
            kassert_eq!(r.pixel(sid, 2, 0), None);
            kassert_eq!(r.pixel(sid, 0, 2), None);
            kassert!(r.events().contains(&(buffer, 0)));
        }
        Ok(())
    }
);

crate::ktest!(
    fn wayland_transform_and_scale_change_recopies_on_attach() {
        for state_only_commit in [false, true] {
            for (size, transform, scale, expected) in [
                (2, t::WlOutputTransform::Value180, 1, [4, 3, 2, 1]),
                (4, t::WlOutputTransform::Normal, 2, [1, 3, 9, 11]),
            ] {
                let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
                let (sid, xdg, _) = r.surface().map_err(|_| "surface")?;
                let (_, buffer, inode) = r.buffer(size, size).map_err(|_| "buffer")?;
                inode
                    .write_at(0, &(1..=size * size).flat_map(u32::to_le_bytes).collect::<Vec<_>>())
                    .map_err(|_| "write")?;
                r.request(xdg, 3, &[0, 0, 2, 2])?;
                r.request(sid, 1, &[buffer, 0, 0])?;
                r.request(sid, 6, &[])?;
                kassert_eq!(r.pixel(sid, 0, 0), Some(1));
                kassert_eq!(r.pixel(sid, 1, 1), Some(size + 2));
                r.clear();
                r.request(sid, 7, &[transform as u32])?;
                r.request(sid, 8, &[scale])?;
                if state_only_commit {
                    COPY_READS.store(0, Ordering::Relaxed);
                    r.request(sid, 6, &[])?;
                    kassert_eq!(COPY_READS.load(Ordering::Relaxed), 0);
                    kassert_eq!(r.pixel(sid, 0, 0), Some(1));
                    kassert_eq!(r.pixel(sid, 1, 1), Some(size + 2));
                    kassert!(!r.events().contains(&(buffer, 0)));
                }
                // Kills the geometry-only comparison mutant: geometry stays 2x2, but sampling changes.
                r.request(sid, 1, &[buffer, 0, 0])?;
                r.request(sid, 6, &[])?;
                kassert_eq!(
                    [r.pixel(sid, 0, 0), r.pixel(sid, 1, 0), r.pixel(sid, 0, 1), r.pixel(sid, 1, 1)],
                    expected.map(Some)
                );
                kassert_eq!(r.pixel(sid, 2, 0), None);
                kassert_eq!(r.pixel(sid, 0, 2), None);
                kassert!(r.events().contains(&(buffer, 0)));
            }
        }
        Ok(())
    }
);

crate::ktest!(
    fn wayland_geometry_shrink_regrow_recopies_on_attach() {
        let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
        let (sid, xdg, _) = r.surface().map_err(|_| "surface")?;
        let (_, buffer, inode) = r.buffer(4, 4).map_err(|_| "buffer")?;
        inode.write_at(0, &(1..=16u32).flat_map(u32::to_le_bytes).collect::<Vec<_>>()).map_err(|_| "write")?;
        r.request(sid, 1, &[buffer, 0, 0])?;
        r.request(sid, 6, &[])?;
        kassert_eq!(r.pixel(sid, 3, 3), Some(16));
        r.clear();
        COPY_READS.store(0, Ordering::Relaxed);
        for size in [2, 4] {
            r.request(xdg, 3, &[0, 0, size, size])?;
            r.request(sid, 6, &[])?;
            kassert_eq!(COPY_READS.load(Ordering::Relaxed), 0);
            kassert_eq!(r.pixel(sid, 1, 1), Some(6));
            kassert!(!r.events().contains(&(buffer, 0)));
        }
        kassert_eq!(r.pixel(sid, 3, 3), Some(0));
        // Kills the no-invalidation-after-resize_preserving mutant: the original copy key matches again.
        r.request(sid, 1, &[buffer, 0, 0])?;
        r.request(sid, 6, &[])?;
        for y in 0..4 {
            for x in 0..4 {
                kassert_eq!(r.pixel(sid, x, y), Some((y * 4 + x + 1) as u32));
            }
        }
        kassert!(r.events().contains(&(buffer, 0)));
        Ok(())
    }
);

crate::ktest!(
    fn wayland_ack_retirement_and_unmap_epoch() {
        let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
        let (sid, top, _) = r.map().map_err(|_| "map")?;
        let State::Surface(s) = &r.client.states[&sid] else { return Err("surface") };
        let xdg = s.xdg.ok_or("xdg")?;
        for _ in 0..3 {
            r.request(top, 9, &[])?;
        }
        let first = r.client.configures.front().unwrap().0;
        let last = r.client.configures.back().unwrap().0;
        r.request(xdg, 4, &[last])?;
        kassert!(r.client.configures.is_empty());
        kassert!(matches!(r.send(xdg,4,&[first]),Err(Fault::Protocol(e)) if e.code == 4));
        r.request(top, 9, &[])?;
        let serial = r.client.configures.back().unwrap().0;
        let (_, other, _) = r.surface().map_err(|_| "other surface")?;
        kassert!(matches!(r.send(other,4,&[serial]),Err(Fault::Protocol(e)) if e.code == 4));
        r.request(sid, 1, &[0, 0, 0])?;
        r.request(sid, 6, &[])?;
        r.request(xdg, 4, &[serial])?;
        let State::Surface(s) = &r.client.states[&sid] else {
            return Err("surface");
        };
        kassert!(!s.acked);
        let (_, buffer, _) = r.buffer(4, 4).map_err(|_| "buffer")?;
        r.request(sid, 1, &[buffer, 0, 0])?;
        kassert!(matches!(r.send(sid,6,&[]),Err(Fault::Protocol(e)) if e.code == 3));
        Ok(())
    }
);

crate::ktest!(
    fn wayland_resize_keeps_accounting() {
        let hub = Hub::new(Desktop::without_screen());
        let mut r = Rig::new(hub.clone(), 1)?;
        let (sid, _, _) = r.map().map_err(|_| "map")?;
        for size in [8, 2] {
            let (_, buffer, _) = r.buffer(size, size).map_err(|_| "buffer")?;
            r.request(sid, 1, &[buffer, 0, 0])?;
            r.request(sid, 6, &[])?;
            kassert_eq!(r.client.counters.memory.load(Ordering::Acquire), size as usize * size as usize * 8);
            kassert_eq!(r.client.counters.windows.load(Ordering::Acquire), 1);
        }
        let other = Rig::new(hub.clone(), 1)?;
        other.client.counters.memory.store(32 * 1024 * 1024 - 32, Ordering::Release);
        let (_, buffer, _) = r.buffer(8, 8).map_err(|_| "buffer")?;
        r.request(sid, 1, &[buffer, 0, 0])?;
        kassert!(
            matches!(r.send(sid,6,&[]),Err(Fault::Protocol(e)) if e.code == 2 && e.message == "Wayland surface memory limit")
        );
        kassert_eq!(r.client.counters.memory.load(Ordering::Acquire), 32);
        let State::Surface(s) = r.client.states.get_mut(&sid).unwrap() else {
            return Err("surface");
        };
        kassert_eq!(s.mapped.as_mut().unwrap().handle.surface_mut().width(), 2);
        r.client.states.remove(&sid);
        kassert_eq!(r.client.counters.memory.load(Ordering::Acquire), 0);
        kassert_eq!(r.client.counters.windows.load(Ordering::Acquire), 0);
        Ok(())
    }
);

crate::ktest!(
    fn wayland_overlapping_damage_reads_once_and_stop_interrupts_batch() {
        let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
        let (sid, _, _) = r.surface().map_err(|_| "surface")?;
        let (_, buffer, _) = r.buffer(8, 8).map_err(|_| "buffer")?;
        r.request(sid, 8, &[2])?;
        for transform in 0..8 {
            r.request(sid, 7, &[transform])?;
            r.request(sid, 1, &[buffer, 0, 0])?;
            r.request(sid, 6, &[])?;
            for _ in 0..32 {
                r.request(sid, 2, &[0, 0, 4, 4])?;
            }
            r.request(sid, 1, &[buffer, 0, 0])?;
            COPY_READS.store(0, Ordering::Relaxed);
            r.request(sid, 6, &[])?;
            kassert_eq!(COPY_READS.load(Ordering::Relaxed), 4);
        }
        let mut batch = Vec::new();
        for id in [r.id(), r.id()] {
            batch.extend_from_slice(&1u32.to_le_bytes());
            batch.extend_from_slice(&((12u32 << 16) | 1).to_le_bytes());
            batch.extend_from_slice(&id.to_le_bytes());
        }
        r.client.stop_after_dispatch = true;
        let before = r.client.decoder.objects().len();
        kassert!(matches!(r.client.receive(&batch, vec![]), Err(Fault::Closed("stopped"))));
        // Only the first registry was dispatched; stop leaves the buffered second one untouched.
        kassert_eq!(r.client.decoder.objects().len(), before + 1);
        r.client.hub.stop.store(false, Ordering::Release);
        r.client.stop_after_dispatch = false;
        r.client.receive(&[], vec![]).map_err(|_| "remaining request")?;

        // Check the row cancellation independently of receive cancellation.
        r.client.hub.stop.store(true, Ordering::Release);
        let State::Buffer(b) = &r.client.states[&buffer] else {
            return Err("buffer");
        };
        let a = Attached { id: buffer, buffer: b.clone() };
        let mut target = lumen_gfx::Surface::with_stride(4, 4, 4).ok_or("target")?;
        kassert!(matches!(
            copy_pixels(
                &a,
                Rect::new(0, 0, 4, 4),
                2,
                t::WlOutputTransform::Normal,
                &[Rect::new(0, 0, 4, 4)],
                &mut target,
                &r.client.hub.stop
            ),
            Err(Fault::Closed("stopped"))
        ));
        Ok(())
    }
);

crate::ktest!(
    fn wayland_error_events_survive_long_names_and_dead_buffers() {
        // The diagnostic prefix has odd length: the leading ASCII byte puts
        // byte 127 inside an é, so a plain truncate(127) would panic.
        for (name, length) in
            [("x".repeat(4060), 127), ("é".repeat(2030), 127), (format!("a{}", "é".repeat(2030)), 126)]
        {
            let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
            let mut bind = 99u32.to_le_bytes().to_vec();
            bind.extend(wire_string(&name));
            bind.extend(1u32.to_le_bytes());
            bind.extend(r.id().to_le_bytes());
            let fault = r.raw(2, 0, bind, vec![]).unwrap_err();
            let (object, code, text) = r.error_event(fault)?;
            kassert_eq!((object, code), (2, 0));
            kassert_eq!(text.len(), length);
            kassert!(text.starts_with("invalid global "));
        }
        for reuse in [false, true] {
            let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
            let (sid, _, _) = r.surface().map_err(|_| "surface")?;
            let (_, buffer, inode) = r.buffer(4, 4).map_err(|_| "buffer")?;
            r.request(sid, 1, &[buffer, 0, 0])?;
            r.request(buffer, 0, &[])?;
            if reuse {
                r.request(3, 1, &[buffer])?;
            }
            inode.truncate(0).map_err(|_| "truncate")?;
            let fault = r.send(sid, 6, &[]).unwrap_err();
            kassert_eq!(r.error_event(fault)?, (1, 3, String::from("error accessing SHM buffer")));
        }
        Ok(())
    }
);

crate::ktest!(
    fn wayland_title_focus_and_per_client_window_cap() {
        let desktop = Desktop::without_screen();
        desktop.resume_for_test();
        let mut r = Rig::new(Hub::new(desktop), 1)?;
        let (sid, top, _) = r.map().map_err(|_| "map")?;
        r.client.service().map_err(|_| "focus event")?;
        let raw = format!("a\n\u{202e}{}", "é".repeat(300));
        r.text(top, 2, &raw).map_err(|_| "title")?;
        r.text(top, 3, &raw).map_err(|_| "app id")?;
        let title = r.window(sid).title();
        // Clear the publication to detect any otherwise invisible republish.
        let State::Surface(s) = r.client.states.get_mut(&sid).ok_or("surface")? else { return Err("surface") };
        let node_id = s.node.get();
        s.mapped.as_mut().ok_or("mapped")?.handle.publish(vec![], vec![]);
        r.text(top, 2, &raw).map_err(|_| "same title")?;
        r.text(top, 3, &raw).map_err(|_| "same app id")?;
        kassert!(Arc::ptr_eq(&title, &r.window(sid).title()));
        kassert!(r.window(sid).published_node(node_id).is_none());
        // Changing only the app id still publishes even though the title stays the same.
        r.text(top, 3, "changed-app").map_err(|_| "changed app id")?;
        kassert_eq!(r.window(sid).published_node(node_id).ok_or("changed node")?.1.name(), "changed-app");
        r.text(top, 3, &raw).map_err(|_| "restore app id")?;
        kassert!(
            title.len() <= 256 && title.contains('\u{fffd}') && !title.chars().any(lumen_wayland::is_unsafe_text_char)
        );
        let State::Surface(s) = &r.client.states[&sid] else {
            return Err("surface");
        };
        let (_, node) = r.window(sid).published_node(s.node.get()).ok_or("node")?;
        kassert_eq!(node.name(), &*title);
        let (second, _, _) = r.map().map_err(|_| "second")?;
        r.client.service().map_err(|_| "focus event")?;
        for (id, want) in [(sid, true), (second, false)] {
            let State::Surface(s) = &r.client.states[&id] else {
                return Err("surface");
            };
            kassert_eq!(s.focused, want);
        }
        for _ in 0..2 {
            r.map().map_err(|_| "four maps")?;
        }
        kassert!(matches!(r.map(),Err(Fault::Protocol(e)) if e.code == 2 && e.message == "too many Wayland windows"));
        Ok(())
    }
);

crate::ktest!(
    fn wayland_protocol_errors_table() {
        // Each row independently removes one validation or changes its exact diagnostic.
        for case in 0..15 {
            let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
            let sid = r.id();
            r.request(3, 0, &[sid])?;
            let xdg = r.id();
            let top = r.id();
            // Reserve and free these ids before rows that allocate buffers first:
            // the wire map correctly rejects gaps above its high-water mark.
            r.request(3, 1, &[xdg])?;
            r.request(3, 1, &[top])?;
            r.request(xdg, 0, &[])?;
            r.request(top, 0, &[])?;
            let (result, iface, object, code, message) = match case {
                0 => {
                    let (_, b, _) = r.buffer(4, 4).map_err(|_| "buffer")?;
                    r.request(sid, 1, &[b, 0, 0])?;
                    (r.send(5, 2, &[xdg, sid]), "xdg_wm_base", 5, 4, String::from("surface already has a buffer"))
                }
                1 => {
                    r.request(5, 2, &[xdg, sid])?;
                    let other = r.id();
                    (r.send(5, 2, &[other, sid]), "xdg_wm_base", 5, 0, String::from("surface already has a role"))
                }
                2 | 3 | 14 => {
                    r.request(5, 2, &[xdg, sid])?;
                    (
                        r.send(
                            xdg,
                            3,
                            &[
                                0,
                                0,
                                if case == 2 {
                                    0
                                } else if case == 14 {
                                    1
                                } else {
                                    u32::MAX
                                },
                                if case == 14 { 0 } else { 1 },
                            ],
                        ),
                        "xdg_surface",
                        xdg,
                        5,
                        String::from("invalid window geometry size"),
                    )
                }
                4 => {
                    r.request(5, 2, &[xdg, sid])?;
                    r.request(xdg, 1, &[top])?;
                    (r.send(xdg, 0, &[]), "xdg_surface", xdg, 6, String::from("role object must be destroyed first"))
                }
                5 => {
                    r.request(5, 2, &[xdg, sid])?;
                    (
                        r.send(sid, 0, &[]),
                        "wl_surface",
                        sid,
                        4,
                        String::from("surface destroyed before its role object"),
                    )
                }
                6..=9 => {
                    let (name, interface, version, message) = match case {
                        6 => (99, "wl_shm", 1, "invalid global wl_shm (99)"),
                        7 => (1, "wl_shm", 1, "invalid interface for global 1: have wl_shm, wanted wl_compositor"),
                        8 => (
                            1,
                            "wl_compositor",
                            0,
                            "invalid version for global wl_compositor (1): 0 is not a valid version",
                        ),
                        _ => (1, "wl_compositor", 5, "invalid version for global wl_compositor (1): have 4, wanted 5"),
                    };
                    let mut body = (name as u32).to_le_bytes().to_vec();
                    body.extend(wire_string(interface));
                    body.extend((version as u32).to_le_bytes());
                    body.extend(r.id().to_le_bytes());
                    (r.raw(2, 0, body, vec![]), "wl_registry", 2, 0, String::from(message))
                }
                10 | 11 => {
                    r.request(5, 2, &[xdg, sid])?;
                    if case == 11 {
                        let (_, b, _) = r.buffer(4, 4).map_err(|_| "buffer")?;
                        r.request(sid, 1, &[b, 0, 0])?;
                    }
                    (r.send(sid, 6, &[]), "xdg_surface", xdg, 1, String::from("xdg_surface must have a role"))
                }
                13 => {
                    r.request(5, 2, &[xdg, sid])?;
                    r.request(xdg, 1, &[top])?;
                    r.request(sid, 6, &[])?;
                    let serial = r.client.configures.back().unwrap().0;
                    r.request(xdg, 4, &[serial])?;
                    let (_, b, _) = r.buffer(4, 4).map_err(|_| "buffer")?;
                    r.request(xdg, 3, &[8, 8, 1, 1])?;
                    r.request(sid, 1, &[b, 0, 0])?;
                    (r.send(sid, 6, &[]), "wl_display", 1, 2, String::from("window geometry clips to empty"))
                }
                _ => {
                    r.request(sid, 0, &[])?;
                    (r.send(sid, 6, &[]), "wl_display", 1, 0, format!("invalid object {sid}"))
                }
            };
            let fault = result.unwrap_err();
            let e = match &fault {
                Fault::Protocol(e) => e.clone(),
                Fault::Wire(e) => e.protocol_error().ok_or("wire diagnostic")?,
                _ => return Err("wrong fault"),
            };
            kassert_eq!((e.interface, e.object_id, e.code, e.message), (iface, object, code, message.clone()));
            kassert_eq!(r.error_event(fault)?, (object, code, message));
        }
        Ok(())
    }
);

crate::ktest!(
    fn wayland_pool_acceptance_and_descriptor_batch_limit() {
        use lumen_vfs::OpenFlags;
        for (flags, size, code, message) in [
            (OpenFlags::O_RDWR, 0, 1, "invalid size (0)"),
            (OpenFlags::O_RDWR, u32::MAX, 1, "invalid size (-1)"),
            (OpenFlags::O_RDWR, 65, 2, "invalid fd"),
            (0, 64, 2, "invalid fd"),
            (OpenFlags::O_RDWR | OpenFlags::O_PATH, 64, 2, "invalid fd"),
        ] {
            let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
            let inode = crate::vfs::tmpfs::new_memfd(b"fd-test", crate::vfs::tmpfs::MemfdSealing::AllowSealing)
                .map_err(|_| "memfd")?;
            inode.truncate(64).map_err(|_| "truncate")?;
            let file = crate::linux::process::KernelFile::new_unchecked_flags(
                inode,
                Arc::from(&b"memfd:fd-test"[..]),
                OpenFlags::from_bits(flags),
            )
            .map_err(|_| "file")?;
            let id = r.id();
            let fault = r
                .raw(
                    4,
                    0,
                    [id, size].into_iter().flat_map(u32::to_le_bytes).collect(),
                    vec![InFlightFile::from_kernel(file)],
                )
                .unwrap_err();
            kassert_eq!(r.error_event(fault)?, (4, code, String::from(message)));
        }
        let ext = crate::vfs::ext4::ktest_util::mount(crate::vfs::build_minimal_ext4_image_blocks(64), 703)?;
        let inode = ext.root.create(b"pool", lumen_vfs::NewInode::root(0o600)).map_err(|_| "ext4 file")?;
        inode.truncate(64).map_err(|_| "ext4 size")?;
        let file = crate::linux::process::KernelFile::new_unchecked_flags(
            inode,
            Arc::from(&b"/pool"[..]),
            OpenFlags::from_bits(OpenFlags::O_RDWR),
        )
        .map_err(|_| "ext4 open")?;
        let mut ext_r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
        let id = ext_r.id();
        let fault = ext_r
            .raw(4, 0, [id, 64].into_iter().flat_map(u32::to_le_bytes).collect(), vec![InFlightFile::from_kernel(file)])
            .unwrap_err();
        kassert_eq!(ext_r.error_event(fault)?, (4, 2, String::from("invalid fd")));
        let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
        let inode = crate::vfs::tmpfs::new_memfd(b"rights-test", crate::vfs::tmpfs::MemfdSealing::AllowSealing)
            .map_err(|_| "memfd")?;
        let file = crate::linux::process::KernelFile::new_memfd(inode).map_err(|_| "file")?;
        let right = InFlightFile::from_kernel(file);
        let mut accepted = Rig::new(Hub::new(Desktop::without_screen()), 2)?;
        let mut boundary = Vec::new();
        for _ in 0..28 {
            boundary.push(right.kernel_clone().map_err(|_| "clone")?);
        }
        accepted.client.receive(&[], boundary).map_err(|_| "28 descriptors refused")?;
        kassert_eq!(accepted.client.held.load(Ordering::Acquire), 28);
        let mut rights = Vec::new();
        for _ in 0..29 {
            rights.push(right.kernel_clone().map_err(|_| "clone")?);
        }
        let fault = r.client.receive(&[], rights).unwrap_err();
        kassert!(matches!(fault, Fault::Wire(WireError::TooManyDescriptors)));
        kassert_eq!(r.client.finish(fault), String::from("too many descriptors"));
        Ok(())
    }
);

crate::ktest!(
    fn wayland_unmapped_callbacks_and_role_lifetimes() {
        let desktop = Desktop::without_screen();
        let mut r = Rig::new(Hub::new(desktop.clone()), 1)?;
        let sid = r.id();
        r.request(3, 0, &[sid])?;
        let (_, buffer, _) = r.buffer(4, 4).map_err(|_| "buffer")?;
        let cb = r.id();
        r.request(sid, 3, &[cb])?;
        r.request(sid, 1, &[buffer, 0, 0])?;
        r.clear();
        r.request(sid, 6, &[])?;
        kassert!(r.events().contains(&(buffer, 0)) && r.events().contains(&(cb, 0)));
        kassert!(r.callback_time(cb).is_some_and(|time| time != 0));
        let (sid, xdg, top) = r.surface().map_err(|_| "surface")?;
        r.request(sid, 1, &[buffer, 0, 0])?;
        let cb = r.id();
        r.request(sid, 3, &[cb])?;
        r.request(sid, 6, &[])?;
        r.request(sid, 1, &[0, 0, 0])?;
        r.clear();
        r.request(sid, 6, &[])?;
        kassert!(r.client.decoder.objects().get(cb).is_some());
        kassert!(r.events().is_empty());
        r.request(sid, 6, &[])?;
        let serial = r.client.configures.back().unwrap().0;
        r.request(xdg, 4, &[serial])?;
        r.request(sid, 1, &[buffer, 0, 0])?;
        r.request(sid, 6, &[])?;
        desktop.present_for_test();
        r.client.service().map_err(|_| "service")?;
        kassert!(r.events().contains(&(cb, 0)));
        r.request(top, 0, &[])?;
        let State::Surface(s) = &r.client.states[&sid] else { return Err("surface") };
        kassert!(!s.configured && !s.acked && s.current.is_none());
        let top = r.id();
        r.request(xdg, 1, &[top])?;
        r.clear();
        r.request(sid, 6, &[])?;
        kassert_eq!(r.events(), vec![(top, 3), (top, 0), (xdg, 0)]);
        // Popups are dismissed once, then ignored; their buffer and callback still complete.
        let popsid = r.id();
        r.request(3, 0, &[popsid])?;
        let popxdg = r.id();
        r.request(5, 2, &[popxdg, popsid])?;
        let pos = r.id();
        r.request(5, 1, &[pos])?;
        let pop = r.id();
        r.clear();
        r.request(popxdg, 2, &[pop, 0, pos])?;
        kassert_eq!(r.events(), vec![(pop, 0), (popxdg, 0), (pop, 1)]);
        r.clear();
        r.request(pop, 2, &[pos, 123])?;
        kassert!(r.events().is_empty());
        let cb = r.id();
        r.request(popsid, 3, &[cb])?;
        r.request(popsid, 1, &[buffer, 0, 0])?;
        r.request(popsid, 6, &[])?;
        kassert!(r.events().contains(&(buffer, 0)) && r.events().contains(&(cb, 0)));
        kassert!(r.callback_time(cb).is_some_and(|time| time != 0));
        Ok(())
    }
);

crate::ktest!(
    fn wayland_accept_refuses_fifth_same_uid() {
        use lumen_sockabi::{SockAddr, UnixName};
        let mut hub = Hub::new(Desktop::without_screen());
        Arc::get_mut(&mut hub).ok_or("unique hub")?.accept_uid = Some(4567);
        super::super::REFUSAL_WARNING.store(u64::MAX, Ordering::Release);
        let listener = crate::net::unix::create_socket(SockKind::Stream, 0).map_err(|_| "listener")?;
        let addr = SockAddr::Unix(UnixName::abstract_name(b"wayland-accept-test").map_err(|_| "address")?);
        listener.bind(&addr).map_err(|_| "bind")?;
        listener.listen(8).map_err(|_| "listen")?;
        let h = hub.clone();
        let l = listener.clone();
        let accept =
            crate::sched::spawn("accept-test", move || super::super::accept_loop(h, l)).map_err(|_| "spawn")?;
        let mut clients = Vec::new();
        for _ in 0..5 {
            let client = crate::net::unix::create_socket(SockKind::Stream, 0).map_err(|_| "client")?;
            client.connect(&addr, true).map_err(|_| "connect")?;
            clients.push(client);
        }
        let deadline = crate::time::now_ns() + 5_000_000_000;
        let mut byte = [0];
        loop {
            match clients[4].recv(&mut RecvIo {
                iov: UserIovec::from_kernel_output(&mut byte),
                flags: 0,
                nonblock: true,
            }) {
                Ok(done) => {
                    kassert_eq!(done.bytes, 0);
                    break;
                }
                Err(errno::EAGAIN) => {
                    kassert!(crate::time::now_ns() < deadline);
                    crate::sched::yield_now();
                }
                _ => return Err("refused peer"),
            }
        }
        kassert_eq!(hub.clients.lock().len(), 4);
        kassert!(hub.clients.lock().iter().all(|s| s.uid == 4567));
        kassert!(crate::desktop::logged("refusing client pid 0: four clients for this uid")? > 0);
        super::super::stop_running(super::super::Running { hub, listener, accept: Some(accept) });
        for client in clients {
            super::super::close(&*client);
        }
        Ok(())
    }
);

crate::ktest!(
    fn wayland_reading_client_registry_batch() {
        let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
        for _ in 0..340 {
            let id = r.id();
            r.request(1, 1, &[id])?;
        }
        let mut batch = Vec::new();
        for _ in 0..340 {
            let id = r.id();
            batch.extend(1u32.to_le_bytes());
            batch.extend(((12u32 << 16) | 1).to_le_bytes());
            batch.extend(id.to_le_bytes());
        }
        kassert_eq!(batch.len(), 4080);
        r.client.receive(&batch, vec![]).map_err(|_| "registry batch")?;
        r.client.flush().map_err(|_| "flush batch")?;
        let mut bytes = [0; 4096];
        let mut received = 0;
        loop {
            match r.peer.recv(&mut RecvIo { iov: UserIovec::from_kernel_output(&mut bytes), flags: 0, nonblock: true })
            {
                Ok(done) => {
                    kassert!(done.bytes > 0);
                    received += done.bytes;
                }
                Err(errno::EAGAIN) => break,
                _ => return Err("registry read"),
            }
        }
        kassert_eq!(received, 680 * 128);
        let cb = r.id();
        r.request(1, 0, &[cb])?;
        Ok(())
    }
);

crate::ktest!(
    fn wayland_output_versions_formats_and_surface_callback_destroy() {
        let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
        for version in [1, 2, 4] {
            let id = r.id();
            let mut body = 4u32.to_le_bytes().to_vec();
            body.extend(wire_string("wl_output"));
            body.extend((version as u32).to_le_bytes());
            body.extend(id.to_le_bytes());
            r.clear();
            r.raw(2, 0, body, vec![]).map_err(|_| "output bind")?;
            let mut expected = vec![(id, 0), (id, 1)];
            if version >= 2 {
                expected.push((id, 3));
            }
            if version >= 4 {
                expected.extend([(id, 4), (id, 5)]);
            }
            if version >= 2 {
                expected.push((id, 2));
            }
            kassert_eq!(r.events(), expected);
        }
        let id = r.id();
        let mut body = 2u32.to_le_bytes().to_vec();
        body.extend(wire_string("wl_shm"));
        body.extend(1u32.to_le_bytes());
        body.extend(id.to_le_bytes());
        r.clear();
        r.raw(2, 0, body, vec![]).map_err(|_| "shm bind")?;
        kassert_eq!(r.events(), vec![(id, 0), (id, 0)]);
        let bytes = r.client.encoder.batch().0;
        kassert_eq!(u32::from_le_bytes(bytes[8..12].try_into().unwrap()), 0);
        kassert_eq!(u32::from_le_bytes(bytes[20..24].try_into().unwrap()), 1);
        let sid = r.id();
        r.request(3, 0, &[sid])?;
        let cb = r.id();
        r.request(sid, 3, &[cb])?;
        r.clear();
        r.request(sid, 0, &[])?;
        kassert!(r.client.decoder.objects().get(cb).is_none());
        kassert_eq!(r.events(), vec![(1, 1), (1, 1)]);
        Ok(())
    }
);

crate::ktest!(
    fn wayland_toplevel_remap_completes_waiting_callback() {
        let desktop = Desktop::without_screen();
        desktop.resume_for_test();
        let mut r = Rig::new(Hub::new(desktop.clone()), 1)?;
        let (sid, top, _) = r.map().map_err(|_| "map")?;
        r.client.service().map_err(|_| "focus")?;
        // Wait on sequence 4 of the old window, without ever presenting it.
        for _ in 0..2 {
            r.request(sid, 6, &[])?;
        }
        let cb = r.id();
        r.request(sid, 3, &[cb])?;
        for _ in 0..3 {
            r.request(sid, 6, &[])?;
        }
        let State::Surface(s) = &r.client.states[&sid] else { return Err("surface") };
        let xdg = s.xdg.ok_or("xdg")?;
        kassert!(s.focused);
        r.request(top, 0, &[])?;
        let top = r.id();
        r.request(xdg, 1, &[top])?;
        r.clear();
        r.request(sid, 6, &[])?;
        // Inspect the first toplevel configure's states on the wire.
        let bytes = r.client.encoder.batch().0;
        let mut at = 0;
        let mut activated = true;
        while at < bytes.len() {
            let id = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
            let word = u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap());
            if id == top && word as u16 == 0 {
                activated = u32::from_le_bytes(bytes[at + 16..at + 20].try_into().unwrap()) != 0;
            }
            at += (word >> 16) as usize;
        }
        let serial = r.client.configures.back().ok_or("configure")?.0;
        r.request(xdg, 4, &[serial])?;
        let (_, buffer, _) = r.buffer(4, 4).map_err(|_| "buffer")?;
        r.request(sid, 1, &[buffer, 0, 0])?;
        r.request(sid, 6, &[])?;
        desktop.present_for_test();
        r.client.service().map_err(|_| "present")?;
        kassert!(r.events().contains(&(cb, 0)));
        kassert!(!activated);
        Ok(())
    }
);

crate::ktest!(
    fn wayland_null_commits_before_mapping_keep_configure() {
        let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
        let (sid, xdg, top) = r.bare_top().map_err(|_| "top")?;
        r.request(sid, 1, &[0, 0, 0])?;
        r.clear();
        r.request(sid, 6, &[])?;
        kassert_eq!(r.events(), vec![(top, 3), (top, 0), (xdg, 0)]);
        let serial = r.client.configures.back().ok_or("configure")?.0;
        r.clear();
        r.request(sid, 1, &[0, 0, 0])?;
        r.request(sid, 6, &[])?;
        kassert!(r.events().is_empty());
        r.request(xdg, 4, &[serial])?;
        let (_, buffer, _) = r.buffer(4, 4).map_err(|_| "buffer")?;
        r.request(sid, 1, &[buffer, 0, 0])?;
        r.request(sid, 6, &[])?;
        kassert_eq!(r.client.counters.windows.load(Ordering::Acquire), 1);
        Ok(())
    }
);

crate::ktest!(
    fn wayland_old_configures_do_not_starve_remap() {
        let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
        let (sid, top, _) = r.map().map_err(|_| "map")?;
        let State::Surface(s) = &r.client.states[&sid] else { return Err("surface") };
        let xdg = s.xdg.ok_or("xdg")?;
        for _ in 0..16 {
            r.request(top, 9, &[])?;
        }
        kassert_eq!(r.client.configures.len(), 16);
        let old = r.client.configures.back().ok_or("old configure")?.0;
        r.request(sid, 1, &[0, 0, 0])?;
        r.request(sid, 6, &[])?;
        r.clear();
        r.request(sid, 6, &[])?;
        kassert!(r.events().contains(&(xdg, 0)));
        kassert_eq!(r.client.configures.len(), 16);
        kassert!(r.client.configures.back().ok_or("new configure")?.0 != old);
        Ok(())
    }
);

crate::ktest!(
    fn wayland_failed_resize_refunds_reservation() {
        for attaching in [false, true] {
            let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
            let (sid, xdg, _) = r.surface().map_err(|_| "surface")?;
            let (_, buffer, _) = r.buffer(8, 8).map_err(|_| "buffer")?;
            r.request(xdg, 3, &[0, 0, 2, 2])?;
            r.request(sid, 1, &[buffer, 0, 0])?;
            r.request(sid, 6, &[])?;
            let State::Surface(s) = r.client.states.get_mut(&sid).ok_or("surface")? else { return Err("surface") };
            s.mapped.as_mut().ok_or("mapped")?.handle.fail_next_resize_for_test();
            r.request(xdg, 3, &[0, 0, 8, 8])?;
            if attaching {
                r.request(sid, 1, &[buffer, 0, 0])?;
            }
            kassert!(matches!(r.send(sid, 6, &[]), Err(Fault::Protocol(e)) if e.code == 2));
            kassert_eq!(r.client.counters.memory.load(Ordering::Acquire), 32);
            kassert_eq!(r.client.counters.windows.load(Ordering::Acquire), 1);
            let State::Surface(s) = r.client.states.get_mut(&sid).ok_or("surface")? else { return Err("surface") };
            kassert_eq!(s.mapped.as_mut().ok_or("mapped")?.handle.surface_mut().width(), 2);
            r.client.states.remove(&sid);
            kassert_eq!(r.client.counters.memory.load(Ordering::Acquire), 0);
        }
        Ok(())
    }
);

crate::ktest!(
    fn wayland_copy_fault_preserves_non_buffer_errors() {
        for live in [false, true] {
            let fault = buffer_copy_fault(memory("copy row allocation"), live);
            kassert!(matches!(fault, Fault::Protocol(e) if e.interface == "wl_display"
                && e.object_id == 1 && e.code == 2 && e.message == "copy row allocation"));
        }
        Ok(())
    }
);

crate::ktest!(
    fn wayland_disconnect_uses_codec_and_socket_reasons() {
        for (fault, reason) in [
            (WireError::Truncated, "truncated message or unconsumed descriptors"),
            (WireError::Map(lumen_wayland::MapError::InvalidId), "invalid object-map operation"),
        ] {
            let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
            kassert_eq!(r.client.finish(Fault::Wire(fault)), reason);
        }
        // Exercise both the error-event backlog flush and the final flush.
        for backlog in [false, true] {
            let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
            if backlog {
                loop {
                    match r.client.encoder.event(
                        r.client.decoder.objects(),
                        1,
                        0,
                        vec![A::Object(1), A::Uint(3), string(&"x".repeat(127))],
                    ) {
                        Ok(()) => {}
                        Err(EncodeError::Backlog) => break,
                        Err(_) => return Err("encode"),
                    }
                }
            }
            super::super::ERROR_WARNING.store(u64::MAX, Ordering::Release);
            super::super::close(&*r.peer);
            let fault = error("wl_display", 1, 3, "x".repeat(127));
            kassert_eq!(r.client.finish(fault), "hangup");
            kassert_eq!(super::super::ERROR_WARNING.load(Ordering::Acquire), u64::MAX);
        }
        Ok(())
    }
);
