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
                false,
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
            false,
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
            false,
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
                false,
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
        // 156 bytes of W2/W3 globals, plus W4's wl_subcompositor (40),
        // wl_data_device_manager (44) and zxdg_decoration_manager_v1 (48).
        kassert_eq!(received, 680 * (156 + 40 + 44 + 48));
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
                        no_fd_args(vec![A::Object(1), A::Uint(3), string(&"x".repeat(127))]),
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

impl Rig {
    fn bind_seat(&mut self, version: u32) -> Result<u32> {
        let id = self.id();
        let mut body = 5u32.to_le_bytes().to_vec();
        body.extend(wire_string("wl_seat"));
        body.extend(version.to_le_bytes());
        body.extend(id.to_le_bytes());
        self.raw(2, 0, body, vec![])?;
        Ok(id)
    }
    fn drain_peer(&mut self) -> core::result::Result<(Vec<u8>, Vec<InFlightFile>), &'static str> {
        let mut bytes = Vec::new();
        let mut rights = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            match self.peer.recv(&mut RecvIo {
                iov: UserIovec::from_kernel_output(&mut chunk),
                flags: 0,
                nonblock: true,
            }) {
                Ok(done) if done.bytes > 0 => {
                    bytes.extend_from_slice(&chunk[..done.bytes]);
                    rights.extend(done.rights);
                }
                Ok(_) | Err(errno::EAGAIN) => break,
                Err(_) => return Err("peer recv"),
            }
        }
        Ok((bytes, rights))
    }
}

fn decode_wire_events(mut bytes: &[u8]) -> Vec<(u32, u16, Vec<u32>)> {
    let mut out = Vec::new();
    while bytes.len() >= 8 {
        let id = u32::from_le_bytes(bytes[..4].try_into().unwrap());
        let word = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
        let size = (word >> 16) as usize;
        let words = bytes[8..size].as_chunks::<4>().0.iter().map(|c| u32::from_le_bytes(*c)).collect();
        out.push((id, word as u16, words));
        bytes = &bytes[size..];
    }
    out
}

crate::ktest!(
    fn wayland_get_keyboard_on_a_focused_window_sends_enter() {
        let desktop = Desktop::without_screen();
        desktop.resume_for_test();
        let mut r = Rig::new(Hub::new(desktop), 1)?;
        let (sid, _, _) = r.map().map_err(|_| "map")?;
        r.client.service().map_err(|_| "focus")?;
        r.clear();
        // v5 seat: capabilities + name; get_keyboard: keymap + repeat_info + enter + modifiers.
        let seat5 = r.bind_seat(5).map_err(|_| "bind seat v5")?;
        kassert_eq!(r.events(), vec![(seat5, 0), (seat5, 1)]);
        r.clear();
        let kbd5 = r.id();
        r.request(seat5, 1, &[kbd5])?;
        kassert_eq!(r.events(), vec![(kbd5, 0), (kbd5, 5), (kbd5, 1), (kbd5, 4)]);
        r.client.flush().map_err(|_| "flush keymap")?;
        let (bytes, rights) = r.drain_peer()?;
        kassert_eq!(rights.len(), 1);
        let evs = decode_wire_events(&bytes);
        kassert_eq!(evs[0].0, kbd5);
        kassert_eq!(evs[0].1, 0); // keymap
        kassert_eq!(evs[0].2[0], 1); // XKB_V1
        let klen = evs[0].2[1] as usize;
        let mut buf = vec![0u8; klen];
        let got = rights[0].file().read_at(0, &mut buf).map_err(|_| "read keymap")?;
        kassert_eq!(got, klen);
        kassert_eq!(buf.last().copied(), Some(0));
        kassert!(core::str::from_utf8(&buf[..klen - 1]).is_ok_and(|s| s.contains("xkb_keymap {")));
        // Sealed memfd has SEAL|SHRINK|GROW|WRITE and refuses writes from clients.
        let expected_seals = crate::vfs::tmpfs::Seals::SEAL
            .union(crate::vfs::tmpfs::Seals::SHRINK)
            .union(crate::vfs::tmpfs::Seals::GROW)
            .union(crate::vfs::tmpfs::Seals::WRITE);
        kassert_eq!(crate::vfs::tmpfs::get_seals(&**rights[0].file().inode()), Ok(expected_seals));
        kassert!(rights[0].file().inode().write_at(0, b"x").is_err());
        kassert_eq!(evs[1].1, 5); // repeat_info
        kassert_eq!(evs[1].2, vec![25, 600]);
        kassert_eq!(evs[2].1, 1); // enter
        kassert_eq!(evs[2].2[1], sid);
        kassert_eq!(evs[2].2[2], 0); // empty keys array
        kassert_eq!(evs[3].1, 4); // modifiers
        // v1 seat: capabilities only (no name); get_keyboard: no repeat_info, still sends enter + modifiers.
        let seat1 = r.bind_seat(1).map_err(|_| "bind seat v1")?;
        kassert_eq!(r.events(), vec![(seat1, 0)]);
        r.clear();
        let kbd1 = r.id();
        r.request(seat1, 1, &[kbd1])?;
        kassert_eq!(r.events(), vec![(kbd1, 0), (kbd1, 1), (kbd1, 4)]);
        Ok(())
    }
);

crate::ktest!(
    fn wayland_keys_only_to_the_focused_client() {
        use lumen_input::{KeyAction, KeyCode, KeyEvent, Mods};
        let desktop = Desktop::without_screen();
        desktop.resume_for_test();
        let hub = Hub::new(desktop.clone());
        let mut a = Rig::new(hub.clone(), 1)?;
        let mut b = Rig::new(hub, 2)?;
        let seat_a = a.bind_seat(5).map_err(|_| "seat a")?;
        let kbd_a = a.id();
        a.request(seat_a, 1, &[kbd_a])?;
        let seat_b = b.bind_seat(5).map_err(|_| "seat b")?;
        let kbd_b = b.id();
        b.request(seat_b, 1, &[kbd_b])?;
        let (sid_a, _, _) = a.map().map_err(|_| "map a")?;
        let win_a = a.window(sid_a).id();
        a.client.service().map_err(|_| "service a init")?;
        kassert!(a.events().contains(&(kbd_a, 1)));
        a.clear();
        let (sid_b, _, _) = b.map().map_err(|_| "map b")?;
        let win_b = b.window(sid_b).id();
        a.client.service().map_err(|_| "service a after b")?;
        b.client.service().map_err(|_| "service b init")?;
        // B's first window takes focus from A.
        kassert!(a.events().contains(&(kbd_a, 2)));
        kassert!(b.events().contains(&(kbd_b, 1)));
        a.clear();
        b.clear();
        // Focus A explicitly so A is the focused client; verify enter is followed by modifiers.
        desktop.focus(win_a);
        a.client.service().map_err(|_| "service a focus")?;
        b.client.service().map_err(|_| "service b unfocus")?;
        let a_focus_evs: Vec<_> = a.events().into_iter().filter(|&(id, _)| id == kbd_a).map(|(_, op)| op).collect();
        kassert_eq!(a_focus_evs, vec![1, 4]);
        kassert!(b.events().contains(&(kbd_b, 2)));
        a.clear();
        b.clear();

        let press = |code, mods| KeyEvent {
            code,
            action: KeyAction::Press { text: None },
            mods,
            altgr_composed: false,
            after_drop: false,
        };
        let release =
            |code, mods| KeyEvent { code, action: KeyAction::Release, mods, altgr_composed: false, after_drop: false };
        // Press A, hardware repeat (must be dropped), release A, then press+release A again
        // (kills dropping `swap_remove` from the release path).
        desktop.deliver_key_for_test(press(KeyCode::A, Mods::NONE));
        desktop.deliver_key_for_test(press(KeyCode::A, Mods::NONE));
        desktop.deliver_key_for_test(release(KeyCode::A, Mods::NONE));
        desktop.deliver_key_for_test(press(KeyCode::A, Mods::NONE));
        desktop.deliver_key_for_test(release(KeyCode::A, Mods::NONE));
        a.client.service().map_err(|_| "service a keys")?;
        b.client.service().map_err(|_| "service b keys")?;
        let a_evs = decode_wire_events(a.client.encoder.batch().0);
        let a_keys: Vec<_> = a_evs.iter().filter(|e| e.0 == kbd_a && e.1 == 3).map(|e| (e.2[2], e.2[3])).collect();
        kassert_eq!(a_keys, vec![(30, 1), (30, 0), (30, 1), (30, 0)]);
        kassert!(b.events().is_empty());

        // Shift + LWin modifiers propagate and clear.
        a.clear();
        desktop.deliver_key_for_test(press(KeyCode::LShift, Mods::NONE.with_shift()));
        desktop.deliver_key_for_test(press(KeyCode::LWin, Mods::NONE.with_shift()));
        desktop.deliver_key_for_test(release(KeyCode::LWin, Mods::NONE.with_shift()));
        desktop.deliver_key_for_test(release(KeyCode::LShift, Mods::NONE));
        a.client.service().map_err(|_| "service a mods")?;
        let mod_evs: Vec<_> = decode_wire_events(a.client.encoder.batch().0)
            .into_iter()
            .filter(|e| e.0 == kbd_a && e.1 == 4)
            .map(|e| e.2[1])
            .collect();
        kassert_eq!(mod_evs, vec![1, 1 | 64, 1, 0]);

        // Switch focus to B: A leaves, B enters, subsequent keys go only to B.
        a.clear();
        b.clear();
        desktop.focus(win_b);
        desktop.deliver_key_for_test(press(KeyCode::B, Mods::NONE));
        desktop.deliver_key_for_test(release(KeyCode::B, Mods::NONE));
        a.client.service().map_err(|_| "service a after switch")?;
        b.client.service().map_err(|_| "service b after switch")?;
        let a_evs = decode_wire_events(a.client.encoder.batch().0);
        kassert!(a_evs.iter().any(|e| e.0 == kbd_a && e.1 == 2 && e.2[1] == sid_a));
        kassert!(!a_evs.iter().any(|e| e.0 == kbd_a && e.1 == 3));
        let b_evs = decode_wire_events(b.client.encoder.batch().0);
        kassert!(b_evs.iter().any(|e| e.0 == kbd_b && e.1 == 1 && e.2[1] == sid_b));
        let b_keys: Vec<_> = b_evs.iter().filter(|e| e.0 == kbd_b && e.1 == 3).map(|e| (e.2[2], e.2[3])).collect();
        kassert_eq!(b_keys, vec![(48, 1), (48, 0)]);

        // Unmap sends keyboard leave.
        b.clear();
        b.request(sid_b, 1, &[0, 0, 0])?;
        b.request(sid_b, 6, &[])?;
        let leave_evs = decode_wire_events(b.client.encoder.batch().0);
        kassert!(leave_evs.iter().any(|e| e.0 == kbd_b && e.1 == 2 && e.2[1] == sid_b));
        Ok(())
    }
);

crate::ktest!(
    fn wayland_seat_caps_four_keyboards_and_four_pointers() {
        // Keyboards: 4 allowed, release frees a slot, 5th fails with no_memory.
        let mut rk = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
        let seat = rk.bind_seat(5).map_err(|_| "seat")?;
        let mut kbds = Vec::new();
        for _ in 0..4 {
            let k = rk.id();
            rk.request(seat, 1, &[k])?;
            kbds.push(k);
        }
        rk.request(kbds[0], 0, &[])?;
        let repl_k = rk.id();
        rk.request(seat, 1, &[repl_k])?;
        let fifth_k = rk.id();
        kassert!(matches!(
            rk.send(seat, 1, &[fifth_k]),
            Err(Fault::Protocol(e)) if e.interface == "wl_display" && e.code == 2 && e.message == "too many Wayland keyboards"
        ));

        // Pointers: 4 allowed, release frees a slot, 5th fails with no_memory.
        let mut rp = Rig::new(Hub::new(Desktop::without_screen()), 2)?;
        let seat = rp.bind_seat(5).map_err(|_| "seat p")?;
        let mut ptrs = Vec::new();
        for _ in 0..4 {
            let p = rp.id();
            rp.request(seat, 0, &[p])?;
            ptrs.push(p);
        }
        rp.request(ptrs[0], 1, &[])?;
        let repl_p = rp.id();
        rp.request(seat, 0, &[repl_p])?;
        let fifth_p = rp.id();
        kassert!(matches!(
            rp.send(seat, 0, &[fifth_p]),
            Err(Fault::Protocol(e)) if e.interface == "wl_display" && e.code == 2 && e.message == "too many Wayland pointers"
        ));

        // Touch is unsupported: wl_seat.error.missing_capability (0).
        let mut rt = Rig::new(Hub::new(Desktop::without_screen()), 3)?;
        let seat = rt.bind_seat(5).map_err(|_| "seat t")?;
        let touch = rt.id();
        kassert!(matches!(
            rt.send(seat, 2, &[touch]),
            Err(Fault::Protocol(e)) if e.interface == "wl_seat" && e.code == 0
        ));
        Ok(())
    }
);

crate::ktest!(
    fn wayland_pointer_hover_buttons_and_cursor_surface() {
        use lumen_input::Buttons;
        use lumen_wm::Pointer;
        let desktop = Desktop::without_screen();
        desktop.resume_for_test();
        let mut r = Rig::new(Hub::new(desktop.clone()), 1)?;
        let seat = r.bind_seat(5).map_err(|_| "seat")?;
        let ptr = r.id();
        r.request(seat, 0, &[ptr])?;
        let (sid, _, _) = r.map().map_err(|_| "map")?;
        let wid = r.window(sid).id();
        let rect = desktop.client_rect_for_test(wid).ok_or("rect")?;
        r.client.service().map_err(|_| "init service")?;
        r.clear();

        // Hover enter -> motion -> click -> leave.
        desktop.pointer_for_test(Pointer::at(rect.x() + 1, rect.y() + 1, Buttons::NONE));
        desktop.pointer_for_test(Pointer::at(rect.x() + 2, rect.y() + 1, Buttons::NONE));
        desktop.pointer_for_test(Pointer::at(rect.x() + 2, rect.y() + 1, Buttons::LEFT));
        desktop.pointer_for_test(Pointer::at(rect.x() + 2, rect.y() + 1, Buttons::NONE));
        r.client.service().map_err(|_| "pointer events")?;
        let evs: Vec<_> = decode_wire_events(r.client.encoder.batch().0)
            .into_iter()
            .filter(|e| e.0 == ptr)
            .map(|e| (e.1, e.2))
            .collect();
        let ops: Vec<_> = evs.iter().map(|(op, _)| *op).collect();
        // enter+frame, motion+frame, button(down)+frame, button(up)+frame.
        kassert_eq!(ops, vec![0, 5, 2, 5, 3, 5, 3, 5]);
        let enter_serial = evs[0].1[0];
        kassert_eq!(evs[0].1[1], sid);
        kassert_eq!((evs[0].1[2], evs[0].1[3]), (256, 256));
        // Motion args: (2 * 256, 1 * 256) = (512, 256).
        kassert_eq!((evs[2].1[1], evs[2].1[2]), (512, 256));
        kassert_eq!((evs[4].1[2], evs[4].1[3]), (0x110, 1));
        kassert_eq!((evs[6].1[2], evs[6].1[3]), (0x110, 0));

        // Right (0x111) and Middle (0x112) buttons.
        r.clear();
        desktop.pointer_for_test(Pointer::at(rect.x() + 2, rect.y() + 1, Buttons::RIGHT));
        desktop.pointer_for_test(Pointer::at(rect.x() + 2, rect.y() + 1, Buttons::NONE));
        desktop.pointer_for_test(Pointer::at(rect.x() + 2, rect.y() + 1, Buttons::MIDDLE));
        desktop.pointer_for_test(Pointer::at(rect.x() + 2, rect.y() + 1, Buttons::NONE));
        r.client.service().map_err(|_| "right/middle")?;
        let btns: Vec<_> = decode_wire_events(r.client.encoder.batch().0)
            .into_iter()
            .filter(|e| e.0 == ptr && e.1 == 3)
            .map(|e| (e.2[2], e.2[3]))
            .collect();
        kassert_eq!(btns, vec![(0x111, 1), (0x111, 0), (0x112, 1), (0x112, 0)]);

        // Cursor surface gets cursor role; its frame callback waits for entered window's present.
        let cursor = r.id();
        r.request(3, 0, &[cursor])?;
        r.request(ptr, 0, &[enter_serial, cursor, 0, 0])?;
        let (_, cbuf, _) = r.buffer(4, 4).map_err(|_| "cursor buffer")?;
        let cb = r.id();
        r.request(cursor, 3, &[cb])?;
        r.clear();
        // Attaching a buffer to a cursor surface releases it immediately with no new window.
        r.request(cursor, 1, &[cbuf, 0, 0])?;
        r.request(cursor, 6, &[])?;
        kassert_eq!(r.client.counters.windows.load(Ordering::Acquire), 1);
        kassert!(r.events().contains(&(cbuf, 0)));
        r.client.service().map_err(|_| "pre-present")?;
        kassert!(!r.events().contains(&(cb, 0)));
        desktop.present_for_test();
        r.client.service().map_err(|_| "post-present")?;
        kassert!(r.events().contains(&(cb, 0)));

        // Move off window -> pointer leave + frame.
        r.clear();
        desktop.pointer_for_test(Pointer::at(0, 0, Buttons::NONE));
        r.client.service().map_err(|_| "leave")?;
        let ops: Vec<_> = r.events().into_iter().filter(|&(id, _)| id == ptr).map(|(_, op)| op).collect();
        kassert_eq!(ops, vec![1, 5]);

        // With nothing entered, a cursor surface's frame callback completes immediately without present.
        let cb_now = r.id();
        r.request(cursor, 3, &[cb_now])?;
        r.clear();
        r.request(cursor, 6, &[])?;
        kassert!(r.events().contains(&(cb_now, 0)));

        // Re-enter and unmap -> unmap sends pointer leave + frame.
        r.clear();
        desktop.pointer_for_test(Pointer::at(rect.x() + 1, rect.y() + 1, Buttons::NONE));
        r.client.service().map_err(|_| "re-enter")?;
        r.clear();
        r.request(sid, 1, &[0, 0, 0])?;
        r.request(sid, 6, &[])?;
        let ops: Vec<_> = r.events().into_iter().filter(|&(id, _)| id == ptr).map(|(_, op)| op).collect();
        kassert_eq!(ops, vec![1, 5]);

        // Cursor commit validates buffer size against scale (check_size).
        let (_, odd_buf, _) = r.buffer(3, 3).map_err(|_| "odd cursor buf")?;
        r.request(cursor, 8, &[2])?;
        r.request(cursor, 1, &[odd_buf, 0, 0])?;
        kassert!(matches!(r.send(cursor, 6, &[]), Err(Fault::Protocol(e)) if e.interface == "wl_surface"));

        // Role conflicts: xdg_surface on a cursor surface, and set_cursor on an xdg surface.
        let d1 = Desktop::without_screen();
        d1.resume_for_test();
        let mut r1 = Rig::new(Hub::new(d1.clone()), 2)?;
        let s1 = r1.bind_seat(5).map_err(|_| "seat r1")?;
        let p1 = r1.id();
        r1.request(s1, 0, &[p1])?;
        let (m1, _, _) = r1.map().map_err(|_| "map r1")?;
        let rect1 = d1.client_rect_for_test(r1.window(m1).id()).ok_or("rect1")?;
        r1.clear();
        d1.pointer_for_test(Pointer::at(rect1.x() + 1, rect1.y() + 1, Buttons::NONE));
        r1.client.service().map_err(|_| "enter r1")?;
        let ser1 = decode_wire_events(r1.client.encoder.batch().0)
            .into_iter()
            .find(|e| e.0 == p1 && e.1 == 0)
            .ok_or("enter ser1")?
            .2[0];
        let c1 = r1.id();
        r1.request(3, 0, &[c1])?;
        r1.request(p1, 0, &[ser1, c1, 0, 0])?;
        let bad_xdg = r1.id();
        kassert!(matches!(r1.send(5, 2, &[bad_xdg, c1]), Err(Fault::Protocol(e)) if e.code == 0));

        let d2 = Desktop::without_screen();
        d2.resume_for_test();
        let mut r2 = Rig::new(Hub::new(d2.clone()), 3)?;
        let s2 = r2.bind_seat(5).map_err(|_| "seat r2")?;
        let p2 = r2.id();
        r2.request(s2, 0, &[p2])?;
        let (m2, _, _) = r2.map().map_err(|_| "map r2")?;
        let rect2 = d2.client_rect_for_test(r2.window(m2).id()).ok_or("rect2")?;
        r2.clear();
        d2.pointer_for_test(Pointer::at(rect2.x() + 1, rect2.y() + 1, Buttons::NONE));
        r2.client.service().map_err(|_| "enter r2")?;
        let ser2 = decode_wire_events(r2.client.encoder.batch().0)
            .into_iter()
            .find(|e| e.0 == p2 && e.1 == 0)
            .ok_or("enter ser2")?
            .2[0];
        let (xdg_surf, _, _) = r2.surface().map_err(|_| "surf r2")?;
        kassert!(matches!(r2.send(p2, 0, &[ser2, xdg_surf, 0, 0]), Err(Fault::Protocol(e)) if e.code == 0));
        Ok(())
    }
);

crate::ktest!(
    fn wayland_surface_type_and_key_require_focus() {
        use lumen_ui::{Action, InvokeError, Served};
        let desktop = Desktop::without_screen();
        desktop.resume_for_test();
        let mut r = Rig::new(Hub::new(desktop.clone()), 1)?;
        let seat = r.bind_seat(5).map_err(|_| "seat")?;
        let kbd = r.id();
        r.request(seat, 1, &[kbd])?;
        let (sid, _, _) = r.map().map_err(|_| "map")?;
        let (sid2, _, _) = r.map().map_err(|_| "map2")?;
        let win2 = r.window(sid2).id();
        r.client.service().map_err(|_| "service")?;
        r.client.flush().map_err(|_| "flush init")?;
        let _ = r.drain_peer()?;
        let State::Surface(s) = &r.client.states[&sid] else { return Err("surface") };
        kassert!(s.focused);
        let node = s.node.get();

        // Focused surface: type "Hi" sends LShift+H then I.
        let (req, reply) = crate::ui::Request::new(node, Action::Type(String::from("Hi")));
        let _ = desktop.push_request(r.window(sid).id(), req);
        r.client.service().map_err(|_| "type Hi")?;
        let ans = reply.take();
        kassert!(matches!(ans, Some(crate::ui::Answer::Ran(Served::Row { .. }))));
        let (bytes, _) = r.drain_peer()?;
        let evs = decode_wire_events(&bytes);
        let keys: Vec<_> = evs.iter().filter(|e| e.0 == kbd && e.1 == 3).map(|e| (e.2[2], e.2[3])).collect();
        let mods: Vec<_> = evs.iter().filter(|e| e.0 == kbd && e.1 == 4).map(|e| e.2[1]).collect();
        // LShift(42) down, H(35) down/up, LShift(42) up, I(23) down/up; modifiers Shift(1) then 0.
        kassert_eq!(keys, vec![(42, 1), (35, 1), (35, 0), (42, 0), (23, 1), (23, 0)]);
        kassert_eq!(mods, vec![1, 0]);

        // Untypable character after a valid one ("a☃") answers Failed without sending any key.
        let (req, reply) = crate::ui::Request::new(node, Action::Type(String::from("a\u{2603}")));
        let _ = desktop.push_request(r.window(sid).id(), req);
        r.client.service().map_err(|_| "type snowman")?;
        kassert!(matches!(reply.take(), Some(crate::ui::Answer::Ran(Served::Failed(_)))));
        let (bytes, _) = r.drain_peer()?;
        kassert!(bytes.is_empty());

        // Named key Enter and Ctrl+c.
        let (req, reply) = crate::ui::Request::new(node, Action::Key(String::from("Ctrl+c")));
        let _ = desktop.push_request(r.window(sid).id(), req);
        r.client.service().map_err(|_| "key Ctrl+c")?;
        kassert!(matches!(reply.take(), Some(crate::ui::Answer::Ran(Served::Row { .. }))));
        let (bytes, _) = r.drain_peer()?;
        let keys: Vec<_> = decode_wire_events(&bytes)
            .into_iter()
            .filter(|e| e.0 == kbd && e.1 == 3)
            .map(|e| (e.2[2], e.2[3]))
            .collect();
        kassert_eq!(keys, vec![(29, 1), (46, 1), (46, 0), (29, 0)]);

        // Unknown key name answers Arguments error.
        let (req, reply) = crate::ui::Request::new(node, Action::Key(String::from("NoSuchKey")));
        let _ = desktop.push_request(r.window(sid).id(), req);
        r.client.service().map_err(|_| "bad key")?;
        kassert!(matches!(reply.take(), Some(crate::ui::Answer::Ran(Served::Error(InvokeError::Arguments)))));

        // Unfocused surface refuses type and key with Failed("not focused").
        desktop.focus(win2);
        r.client.service().map_err(|_| "lose focus")?;
        let _ = r.drain_peer()?;
        for action in [Action::Type(String::from("x")), Action::Key(String::from("Enter"))] {
            let (req, reply) = crate::ui::Request::new(node, action);
            let _ = desktop.push_request(r.window(sid).id(), req);
            r.client.service().map_err(|_| "unfocused invoke")?;
            kassert!(matches!(
                reply.take(),
                Some(crate::ui::Answer::Ran(Served::Failed(msg))) if msg == "not focused"
            ));
        }

        // German layout (has_altgr): typing '@' presses RAltGr (100) + Q (16) and sets Mod5 (128).
        let de_desktop = Desktop::without_screen();
        de_desktop.resume_for_test();
        let mut de = Rig::new(Hub::new_with_layout(de_desktop.clone(), "de"), 1)?;
        let de_seat = de.bind_seat(5).map_err(|_| "de seat")?;
        let de_kbd = de.id();
        de.request(de_seat, 1, &[de_kbd])?;
        let (de_sid, _, _) = de.map().map_err(|_| "de map")?;
        de.client.service().map_err(|_| "de service")?;
        de.client.flush().map_err(|_| "de flush")?;
        let _ = de.drain_peer()?;
        let State::Surface(ds) = &de.client.states[&de_sid] else { return Err("de surface") };
        let de_node = ds.node.get();
        let (req, reply) = crate::ui::Request::new(de_node, Action::Type(String::from("@")));
        let _ = de_desktop.push_request(de.window(de_sid).id(), req);
        de.client.service().map_err(|_| "de type @")?;
        kassert!(matches!(reply.take(), Some(crate::ui::Answer::Ran(Served::Row { .. }))));
        let (bytes, _) = de.drain_peer()?;
        let evs = decode_wire_events(&bytes);
        let keys: Vec<_> = evs.iter().filter(|e| e.0 == de_kbd && e.1 == 3).map(|e| (e.2[2], e.2[3])).collect();
        let mods: Vec<_> = evs.iter().filter(|e| e.0 == de_kbd && e.1 == 4).map(|e| e.2[1]).collect();
        kassert_eq!(keys, vec![(100, 1), (16, 1), (16, 0), (100, 0)]);
        kassert_eq!(mods, vec![128, 0]);

        // Hardware RAltGr press/release on `de` sets Mod5 (128) then clears to 0.
        use lumen_input::{KeyAction, KeyCode, KeyEvent, Mods};
        de_desktop.deliver_key_for_test(KeyEvent {
            code: KeyCode::RAltGr,
            action: KeyAction::Press { text: None },
            mods: Mods::NONE.with_ralt(),
            altgr_composed: false,
            after_drop: false,
        });
        de_desktop.deliver_key_for_test(KeyEvent {
            code: KeyCode::RAltGr,
            action: KeyAction::Release,
            mods: Mods::NONE,
            altgr_composed: false,
            after_drop: false,
        });
        de.client.service().map_err(|_| "de hw ralt")?;
        de.client.flush().map_err(|_| "de hw ralt flush")?;
        let (bytes, _) = de.drain_peer()?;
        let mods: Vec<_> =
            decode_wire_events(&bytes).into_iter().filter(|e| e.0 == de_kbd && e.1 == 4).map(|e| e.2[1]).collect();
        kassert_eq!(mods, vec![128, 0]);
        Ok(())
    }
);

crate::ktest!(
    fn wayland_pointer_geometry_versions_surface_switch_and_set_cursor_serial() {
        use lumen_input::Buttons;
        use lumen_wm::Pointer;
        // C1: window-geometry origin (5, 7) offsets enter, motion and button to surface-local coords.
        let desktop = Desktop::without_screen();
        desktop.resume_for_test();
        let mut r = Rig::new(Hub::new(desktop.clone()), 1)?;
        let seat5 = r.bind_seat(5).map_err(|_| "seat5")?;
        let seat4 = r.bind_seat(4).map_err(|_| "seat4")?;
        let seat1 = r.bind_seat(1).map_err(|_| "seat1")?;
        let ptr4 = r.id();
        r.request(seat4, 0, &[ptr4])?;
        let ptr1 = r.id();
        r.request(seat1, 0, &[ptr1])?;

        let (sid, xdg, _) = r.surface().map_err(|_| "surf")?;
        let (_, buf, _) = r.buffer(16, 16).map_err(|_| "buf")?;
        r.request(xdg, 3, &[5, 7, 4, 4])?; // set_window_geometry(5, 7, 4, 4)
        r.request(sid, 1, &[buf, 0, 0])?;
        r.request(sid, 6, &[])?;
        let rect = desktop.client_rect_for_test(r.window(sid).id()).ok_or("rect")?;
        r.client.service().map_err(|_| "init")?;
        r.clear();

        // Enter before binding ptr5 so get_pointer exercises enter-on-create with geometry offset.
        desktop.pointer_for_test(Pointer::at(rect.x() + 1, rect.y() + 1, Buttons::NONE));
        r.client.service().map_err(|_| "enter before ptr5")?;
        let evs4: Vec<_> = decode_wire_events(r.client.encoder.batch().0).into_iter().filter(|e| e.0 == ptr4).collect();
        let evs1: Vec<_> = decode_wire_events(r.client.encoder.batch().0).into_iter().filter(|e| e.0 == ptr1).collect();
        // v4 and v1 pointers receive enter at ((1+5)*256, (1+7)*256) and NO frame (opcode 5).
        kassert_eq!(evs4.len(), 1);
        kassert_eq!(evs4[0].1, 0);
        kassert_eq!((evs4[0].2[2], evs4[0].2[3]), ((1 + 5) * 256, (1 + 7) * 256));
        kassert_eq!(evs1.len(), 1);
        kassert_eq!(evs1[0].1, 0);
        kassert_eq!((evs1[0].2[2], evs1[0].2[3]), ((1 + 5) * 256, (1 + 7) * 256));

        // C15(b): get_pointer while already over `sid` immediately emits enter + frame at (6, 8).
        r.clear();
        let ptr5 = r.id();
        r.request(seat5, 0, &[ptr5])?;
        let evs5: Vec<_> = decode_wire_events(r.client.encoder.batch().0).into_iter().filter(|e| e.0 == ptr5).collect();
        kassert_eq!(evs5.iter().map(|e| e.1).collect::<Vec<_>>(), vec![0, 5]);
        kassert_eq!((evs5[0].2[2], evs5[0].2[3]), ((1 + 5) * 256, (1 + 7) * 256));

        // Mutants: mint a fresh serial in get_pointer; require exact equality in set_cursor.
        kassert_eq!(evs5[0].2[0], evs4[0].2[0]);
        for serial in [evs4[0].2[0], evs4[0].2[0].wrapping_sub(1)] {
            let cursor = r.id();
            r.request(3, 0, &[cursor])?;
            r.request(ptr4, 0, &[serial, cursor, 0, 0])?;
            kassert!(matches!(&r.client.states[&cursor], State::Surface(s) if s.cursor));
        }

        // Motion and button also add the (5, 7) geometry offset, and v4/v1 still emit no frame.
        r.clear();
        desktop.pointer_for_test(Pointer::at(rect.x() + 2, rect.y() + 3, Buttons::NONE));
        desktop.pointer_for_test(Pointer::at(rect.x() + 2, rect.y() + 3, Buttons::LEFT));
        desktop.pointer_for_test(Pointer::at(rect.x() + 2, rect.y() + 3, Buttons::NONE));
        r.client.service().map_err(|_| "motion+click")?;
        let all = decode_wire_events(r.client.encoder.batch().0);
        let m5 = all.iter().find(|e| e.0 == ptr5 && e.1 == 2).ok_or("motion5")?;
        kassert_eq!((m5.2[1], m5.2[2]), ((2 + 5) * 256, (3 + 7) * 256));
        kassert!(!all.iter().any(|e| (e.0 == ptr4 || e.0 == ptr1) && e.1 == 5));

        // Leave, then click directly at (rect.x()+2, rect.y()+3): implicit enter from button gets offset too.
        desktop.pointer_for_test(Pointer::at(0, 0, Buttons::NONE));
        r.client.service().map_err(|_| "leave off")?;
        r.clear();
        desktop.pointer_for_test(Pointer::at(rect.x() + 2, rect.y() + 3, Buttons::LEFT));
        desktop.pointer_for_test(Pointer::at(rect.x() + 2, rect.y() + 3, Buttons::NONE));
        r.client.service().map_err(|_| "direct click")?;
        let direct = decode_wire_events(r.client.encoder.batch().0);
        let e5 = direct.iter().find(|e| e.0 == ptr5 && e.1 == 0).ok_or("direct enter")?;
        let enter_serial = e5.2[0];
        kassert_eq!((e5.2[2], e5.2[3]), ((2 + 5) * 256, (3 + 7) * 256));
        // wl_pointer.button has no position: a button arm that forgot the offset
        // shows as a motion to the unshifted point.
        kassert!(
            direct
                .iter()
                .filter(|e| e.0 == ptr5 && e.1 == 2)
                .all(|m| (m.2[1], m.2[2]) == ((2 + 5) * 256, (3 + 7) * 256))
        );
        kassert!(direct.iter().any(|e| e.0 == ptr5 && e.1 == 3));
        // The button arms store the position too: a pointer created now enters there.
        r.clear();
        let ptr_late = r.id();
        r.request(seat5, 0, &[ptr_late])?;
        let late = decode_wire_events(r.client.encoder.batch().0);
        let late_enter = late.iter().find(|e| e.0 == ptr_late && e.1 == 0).ok_or("late enter")?;
        kassert_eq!((late_enter.2[2], late_enter.2[3]), ((2 + 5) * 256, (3 + 7) * 256));

        // C9: set_cursor with wrong serial is ignored and assigns no cursor role.
        let wrong_surf = r.id();
        r.request(3, 0, &[wrong_surf])?;
        r.request(ptr5, 0, &[enter_serial.wrapping_add(1), wrong_surf, 0, 0])?;
        let xdg_ok = r.id();
        r.request(5, 2, &[xdg_ok, wrong_surf])?; // succeeds because no cursor role was assigned

        // C9: set_cursor with no pointer focus is ignored and assigns no cursor role.
        desktop.pointer_for_test(Pointer::at(0, 0, Buttons::NONE));
        r.client.service().map_err(|_| "leave for set_cursor")?;
        let unfocused_surf = r.id();
        r.request(3, 0, &[unfocused_surf])?;
        r.request(ptr5, 0, &[enter_serial, unfocused_surf, 0, 0])?;
        let xdg_ok2 = r.id();
        r.request(5, 2, &[xdg_ok2, unfocused_surf])?;

        // Leave-before-enter across two surfaces of the same client (protocol P2.6 b).
        let (sid2, _, _) = r.map().map_err(|_| "map2")?;
        let rect2 = desktop.client_rect_for_test(r.window(sid2).id()).ok_or("rect2")?;
        desktop.pointer_for_test(Pointer::at(rect.x() + 1, rect.y() + 1, Buttons::NONE));
        r.client.service().map_err(|_| "enter sid1")?;
        r.clear();
        desktop.pointer_for_test(Pointer::at(rect2.x() + 1, rect2.y() + 1, Buttons::NONE));
        r.client.service().map_err(|_| "switch sid1->sid2")?;
        let seq: Vec<_> = decode_wire_events(r.client.encoder.batch().0)
            .into_iter()
            .filter(|e| e.0 == ptr5)
            .map(|e| (e.1, e.2.get(1).copied()))
            .collect();
        kassert_eq!(seq, vec![(1, Some(sid)), (5, None), (0, Some(sid2)), (5, None)]);
        Ok(())
    }
);

crate::ktest!(
    fn wayland_cursor_callbacks_key_on_window_id() {
        // C8: destroying the entered surface and reusing its surface id for a newly
        // mapped window must treat old cursor callbacks as presented (window id mismatch).
        use lumen_input::Buttons;
        use lumen_wm::Pointer;
        let desktop = Desktop::without_screen();
        desktop.resume_for_test();
        let mut r = Rig::new(Hub::new(desktop.clone()), 1)?;
        let seat = r.bind_seat(5).map_err(|_| "seat")?;
        let ptr = r.id();
        r.request(seat, 0, &[ptr])?;
        let (sid, top, _) = r.map().map_err(|_| "map")?;
        let xdg = match &r.client.states[&sid] {
            State::Surface(s) => s.xdg.ok_or("xdg")?,
            _ => return Err("surface"),
        };
        let rect = desktop.client_rect_for_test(r.window(sid).id()).ok_or("rect")?;
        r.clear();
        desktop.pointer_for_test(Pointer::at(rect.x() + 1, rect.y() + 1, Buttons::NONE));
        r.client.service().map_err(|_| "enter")?;
        let enter_serial = decode_wire_events(r.client.encoder.batch().0)
            .into_iter()
            .find(|e| e.0 == ptr && e.1 == 0)
            .ok_or("enter serial")?
            .2[0];
        // Bump target's commit sequence so the cursor callback awaits a seq > 1.
        r.request(sid, 6, &[])?;
        r.request(sid, 6, &[])?;
        let cursor = r.id();
        r.request(3, 0, &[cursor])?;
        r.request(ptr, 0, &[enter_serial, cursor, 0, 0])?;
        let cb = r.id();
        r.request(cursor, 3, &[cb])?;
        r.request(cursor, 6, &[])?;
        r.clear();
        // Destroy top -> xdg -> sid so `sid` is freed and reusable, then map a brand-new window with the SAME id `sid`.
        r.request(top, 0, &[])?;
        r.request(xdg, 0, &[])?;
        r.request(sid, 0, &[])?;
        r.request(3, 0, &[sid])?;
        let xdg2 = r.id();
        let top2 = r.id();
        r.request(5, 2, &[xdg2, sid])?;
        r.request(xdg2, 1, &[top2])?;
        r.request(sid, 6, &[])?;
        let ser = r.client.configures.back().ok_or("configure")?.0;
        r.request(xdg2, 4, &[ser])?;
        let (_, buf2, _) = r.buffer(4, 4).map_err(|_| "buf2")?;
        r.request(sid, 1, &[buf2, 0, 0])?;
        r.request(sid, 6, &[])?;
        // New window has presented == 0 (< old seq), yet service() must fire `cb` immediately.
        r.clear();
        r.client.service().map_err(|_| "service")?;
        kassert!(r.events().contains(&(cb, 0)));
        Ok(())
    }
);

crate::ktest!(
    fn wayland_routed_modifiers_and_loss_recovery() {
        // D3: routed modifiers on enter (Shift released elsewhere, Caps toggled elsewhere),
        // modifiers-only update on an unpaired release, and C10/C15(f): Lost/Pause/after_drop
        // send leave and clear pressed_keys so a subsequent press re-enters cleanly.
        use lumen_input::{Buttons, KeyAction, KeyCode, KeyEvent, Mods};
        use lumen_wm::{Interruption, Pointer};
        let desktop = Desktop::without_screen();
        desktop.resume_for_test();
        let hub = Hub::new(desktop.clone());
        let mut a = Rig::new(hub.clone(), 1)?;
        let mut b = Rig::new(hub, 2)?;
        let seat_a = a.bind_seat(5).map_err(|_| "seat a")?;
        let kbd_a = a.id();
        let ptr_a = a.id();
        a.request(seat_a, 1, &[kbd_a])?;
        a.request(seat_a, 0, &[ptr_a])?;
        let seat_b = b.bind_seat(5).map_err(|_| "seat b")?;
        let kbd_b = b.id();
        b.request(seat_b, 1, &[kbd_b])?;
        let (sid_a, _, _) = a.map().map_err(|_| "map a")?;
        let win_a = a.window(sid_a).id();
        let rect_a = desktop.client_rect_for_test(win_a).ok_or("rect a")?;
        let (sid_b, _, _) = b.map().map_err(|_| "map b")?;
        let win_b = b.window(sid_b).id();
        desktop.focus(win_a);
        a.client.service().map_err(|_| "a init")?;
        b.client.service().map_err(|_| "b init")?;
        a.clear();
        b.clear();

        let press = |code, mods, after_drop| KeyEvent {
            code,
            action: KeyAction::Press { text: None },
            mods,
            altgr_composed: false,
            after_drop,
        };
        let release =
            |code, mods| KeyEvent { code, action: KeyAction::Release, mods, altgr_composed: false, after_drop: false };

        // 1. Shift pressed in A -> focus moves to B -> B's enter carries Shift(1).
        desktop.deliver_key_for_test(press(KeyCode::LShift, Mods::NONE.with_shift(), false));
        a.client.service().map_err(|_| "a shift")?;
        desktop.focus(win_b);
        a.client.service().map_err(|_| "a lose")?;
        b.client.service().map_err(|_| "b gain")?;
        let b_mods: Vec<_> = decode_wire_events(b.client.encoder.batch().0)
            .into_iter()
            .filter(|e| e.0 == kbd_b && e.1 == 4)
            .map(|e| (e.2[1], e.2[3]))
            .collect();
        kassert_eq!(b_mods, vec![(1, 0)]);

        // 2. Shift released in B (unpaired release carries only modifiers(0, 0)).
        b.clear();
        desktop.deliver_key_for_test(release(KeyCode::LShift, Mods::NONE));
        b.client.service().map_err(|_| "b release shift")?;
        let b_evs = decode_wire_events(b.client.encoder.batch().0);
        kassert!(!b_evs.iter().any(|e| e.0 == kbd_b && e.1 == 3));
        let b_mods: Vec<_> = b_evs.iter().filter(|e| e.0 == kbd_b && e.1 == 4).map(|e| (e.2[1], e.2[3])).collect();
        kassert_eq!(b_mods, vec![(0, 0)]);

        // 3. Refocus A -> A's enter modifiers are (0, 0), NOT stale Shift(1).
        a.clear();
        desktop.focus(win_a);
        a.client.service().map_err(|_| "a refocus")?;
        b.client.service().map_err(|_| "b unfocus")?;
        let a_mods: Vec<_> = decode_wire_events(a.client.encoder.batch().0)
            .into_iter()
            .filter(|e| e.0 == kbd_a && e.1 == 4)
            .map(|e| (e.2[1], e.2[3]))
            .collect();
        kassert_eq!(a_mods, vec![(0, 0)]);

        // 4. Caps Lock toggled while B has focus -> A's next enter shows locked=2.
        desktop.focus(win_b);
        a.client.service().map_err(|_| "a leave")?;
        b.client.service().map_err(|_| "b enter")?;
        desktop.deliver_key_for_test(press(KeyCode::CapsLock, Mods::NONE.with_capslock(), false));
        desktop.deliver_key_for_test(release(KeyCode::CapsLock, Mods::NONE.with_capslock()));
        b.client.service().map_err(|_| "b caps")?;
        a.clear();
        desktop.focus(win_a);
        a.client.service().map_err(|_| "a caps enter")?;
        let a_mods: Vec<_> = decode_wire_events(a.client.encoder.batch().0)
            .into_iter()
            .filter(|e| e.0 == kbd_a && e.1 == 4)
            .map(|e| (e.2[1], e.2[3]))
            .collect();
        kassert_eq!(a_mods, vec![(0, 2)]);

        // 5. C10 & C15(f): Lost sends both keyboard leave and pointer leave; next key re-enters
        //    and does not drop a re-press of the previously held key as a repeat.
        desktop.pointer_for_test(Pointer::at(rect_a.x() + 1, rect_a.y() + 1, Buttons::NONE));
        desktop.deliver_key_for_test(press(KeyCode::A, Mods::NONE, false));
        a.client.service().map_err(|_| "a hold A")?;
        a.clear();
        desktop.interrupt_for_test(Interruption::Gap);
        a.client.service().map_err(|_| "a lost")?;
        let lost_evs = decode_wire_events(a.client.encoder.batch().0);
        kassert!(lost_evs.iter().any(|e| e.0 == kbd_a && e.1 == 2 && e.2[1] == sid_a));
        kassert!(lost_evs.iter().any(|e| e.0 == ptr_a && e.1 == 1 && e.2[1] == sid_a));
        a.clear();
        desktop.deliver_key_for_test(press(KeyCode::A, Mods::NONE, false));
        a.client.service().map_err(|_| "a re-enter A")?;
        let re_evs = decode_wire_events(a.client.encoder.batch().0);
        let kbd_ops: Vec<_> = re_evs.iter().filter(|e| e.0 == kbd_a).map(|e| e.1).collect();
        kassert_eq!(kbd_ops, vec![1, 4, 3]); // enter, modifiers, key A pressed (not dropped as repeat)

        // 6. Pause releases held keys via FocusLost; resume + press A delivers key A again.
        a.clear();
        desktop.interrupt_for_test(Interruption::Pause);
        a.client.service().map_err(|_| "a pause")?;
        kassert!(a.events().contains(&(kbd_a, 2)));
        desktop.resume_for_test();
        a.client.service().map_err(|_| "a resume")?;
        a.clear();
        desktop.deliver_key_for_test(press(KeyCode::A, Mods::NONE, false));
        a.client.service().map_err(|_| "a post-resume A")?;
        kassert!(a.events().contains(&(kbd_a, 3)));

        // 7. KeyGap emits Lost but no PointerLeave. Lost alone must leave the pointer.
        // Mutant: remove seat_pointer_leave from WindowEvent::Lost.
        desktop.pointer_for_test(Pointer::at(rect_a.x() + 1, rect_a.y() + 1, Buttons::NONE));
        a.client.service().map_err(|_| "hover before key gap")?;
        a.clear();
        desktop.deliver_key_for_test(press(KeyCode::A, Mods::NONE, true));
        a.client.service().map_err(|_| "a after_drop")?;
        let drop_ops: Vec<_> =
            decode_wire_events(a.client.encoder.batch().0).into_iter().filter(|e| e.0 == kbd_a).map(|e| e.1).collect();
        kassert_eq!(drop_ops, vec![2, 1, 4, 3]);
        kassert!(a.events().contains(&(ptr_a, 1)));
        Ok(())
    }
);

crate::ktest!(
    fn wayland_type_exact_caps_ctrl_backlog_fault_and_keymap_cap() {
        use lumen_input::{KeyAction, KeyCode, KeyEvent, Mods};
        use lumen_ui::{Action, Served};
        let desktop = Desktop::without_screen();
        desktop.resume_for_test();
        let mut r = Rig::new(Hub::new(desktop.clone()), 1)?;
        let (sid, _, _) = r.map().map_err(|_| "map")?;
        r.client.service().map_err(|_| "init")?;
        let State::Surface(s) = &r.client.states[&sid] else { return Err("surface") };
        let node = s.node.get();

        // C5: with no wl_keyboard bound, both type and key answer Failed("no keyboard").
        for action in [Action::Type(String::from("a")), Action::Key(String::from("Enter"))] {
            let (req, reply) = crate::ui::Request::new(node, action);
            let _ = desktop.push_request(r.window(sid).id(), req);
            r.client.service().map_err(|_| "no kbd")?;
            kassert!(matches!(reply.take(), Some(crate::ui::Answer::Ran(Served::Failed(m))) if m == "no keyboard"));
        }

        // Bind keyboard now.
        let seat = r.bind_seat(5).map_err(|_| "seat")?;
        let kbd = r.id();
        r.request(seat, 1, &[kbd])?;
        r.client.flush().map_err(|_| "flush init")?;
        let _ = r.drain_peer()?;

        // C5: text > 256 chars answers Failed without sending any events.
        let (req, reply) = crate::ui::Request::new(node, Action::Type("a".repeat(257)));
        let _ = desktop.push_request(r.window(sid).id(), req);
        r.client.service().map_err(|_| "over 256")?;
        kassert!(matches!(reply.take(), Some(crate::ui::Answer::Ran(Served::Failed(_)))));
        kassert!(r.drain_peer()?.0.is_empty());

        // C5: `type aA` with Caps Lock ON clears Lock during each stroke and restores it after.
        desktop.deliver_key_for_test(KeyEvent {
            code: KeyCode::CapsLock,
            action: KeyAction::Release,
            mods: Mods::NONE.with_capslock(),
            altgr_composed: false,
            after_drop: false,
        });
        r.client.service().map_err(|_| "caps stream")?;
        r.clear();
        let (req, reply) = crate::ui::Request::new(node, Action::Type(String::from("aA")));
        let _ = desktop.push_request(r.window(sid).id(), req);
        r.client.service().map_err(|_| "type aA caps")?;
        kassert!(matches!(reply.take(), Some(crate::ui::Answer::Ran(Served::Row { .. }))));
        let evs = decode_wire_events(&r.drain_peer()?.0);
        let seq: Vec<_> = evs
            .into_iter()
            .filter(|e| e.0 == kbd)
            .map(|e| match e.1 {
                3 => (3u16, e.2[2], e.2[3]),
                4 => (4u16, e.2[1], e.2[3]),
                op => (op, 0, 0),
            })
            .collect();
        kassert_eq!(
            seq,
            vec![
                // 'a': mods(0,0), A down/up, restore mods(0,2)
                (4, 0, 0),
                (3, 30, 1),
                (3, 30, 0),
                (4, 0, 2),
                // 'A': LShift down, mods(1,0), A down/up, LShift up, restore mods(0,2)
                (3, 42, 1),
                (4, 1, 0),
                (3, 30, 1),
                (3, 30, 0),
                (3, 42, 0),
                (4, 0, 2),
            ]
        );

        // C5: `type a` with physical Ctrl held has NO Ctrl during the stroke, then restores Ctrl;
        // `key Ctrl+c` while LControl is physically held does NOT re-press or release LControl.
        desktop.deliver_key_for_test(KeyEvent {
            code: KeyCode::LControl,
            action: KeyAction::Press { text: None },
            mods: Mods::NONE.with_ctrl(),
            altgr_composed: false,
            after_drop: false,
        });
        r.client.service().map_err(|_| "hold ctrl")?;
        r.client.flush().map_err(|_| "flush ctrl")?;
        let _ = r.drain_peer()?;

        let (req, reply) = crate::ui::Request::new(node, Action::Type(String::from("a")));
        let _ = desktop.push_request(r.window(sid).id(), req);
        r.client.service().map_err(|_| "type a under ctrl")?;
        kassert!(matches!(reply.take(), Some(crate::ui::Answer::Ran(Served::Row { .. }))));
        let evs = decode_wire_events(&r.drain_peer()?.0);
        let mods: Vec<_> = evs.iter().filter(|e| e.0 == kbd && e.1 == 4).map(|e| (e.2[1], e.2[3])).collect();
        let keys: Vec<_> = evs.iter().filter(|e| e.0 == kbd && e.1 == 3).map(|e| (e.2[2], e.2[3])).collect();
        kassert_eq!(mods, vec![(0, 0), (4, 0)]);
        kassert_eq!(keys, vec![(30, 1), (30, 0)]);

        let (req, reply) = crate::ui::Request::new(node, Action::Key(String::from("Ctrl+c")));
        let _ = desktop.push_request(r.window(sid).id(), req);
        r.client.service().map_err(|_| "key ctrl+c under held ctrl")?;
        kassert!(matches!(reply.take(), Some(crate::ui::Answer::Ran(Served::Row { .. }))));
        let evs = decode_wire_events(&r.drain_peer()?.0);
        let keys: Vec<_> = evs.iter().filter(|e| e.0 == kbd && e.1 == 3).map(|e| (e.2[2], e.2[3])).collect();
        // LControl (29) is NOT re-pressed or released; only C (46) is pressed and released.
        kassert_eq!(keys, vec![(46, 1), (46, 0)]);
        desktop.deliver_key_for_test(KeyEvent {
            code: KeyCode::LControl,
            action: KeyAction::Release,
            mods: Mods::NONE,
            altgr_composed: false,
            after_drop: false,
        });
        r.client.service().map_err(|_| "release ctrl")?;
        r.client.flush().map_err(|_| "flush release ctrl")?;
        let _ = r.drain_peer()?;

        // C5: encoder room check — when the socket is full (EAGAIN) and encoder lacks room
        // for a whole stroke, type answers Failed and sends ZERO bytes of the stroke.
        // Fill the socket send buffer until flush() hits EAGAIN, then top up encoder near MAX_OUTGOING.
        let filler = "x".repeat(120);
        loop {
            match r.client.encoder.event(
                r.client.decoder.objects(),
                1,
                0,
                no_fd_args(vec![A::Object(1), A::Uint(3), string(&filler)]),
            ) {
                Ok(()) => {
                    let before = r.client.encoder.batch().0.len();
                    r.client.flush().map_err(|_| "fill flush")?;
                    if r.client.encoder.batch().0.len() == before {
                        // Socket hit EAGAIN; now pack encoder until < 48 bytes remain.
                        break;
                    }
                }
                Err(_) => return Err("unexpected backlog while filling socket"),
            }
        }
        while r.client.encoder.available_bytes() >= 136 {
            r.client
                .encoder
                .event(r.client.decoder.objects(), 1, 0, no_fd_args(vec![A::Object(1), A::Uint(3), string(&filler)]))
                .map_err(|_| "pack big")?;
        }
        while r.client.encoder.available_bytes() >= 48 {
            r.client
                .encoder
                .event(r.client.decoder.objects(), 1, 1, no_fd_args(vec![A::Uint(999)]))
                .map_err(|_| "pack small")?;
        }
        let queued_before = r.client.encoder.batch().0.len();
        let (req, reply) = crate::ui::Request::new(node, Action::Type(String::from("a")));
        let _ = desktop.push_request(r.window(sid).id(), req);
        r.client.service().map_err(|_| "full buffer type")?;
        kassert!(
            matches!(reply.take(), Some(crate::ui::Answer::Ran(Served::Failed(m))) if m == "client buffer full after 0 characters")
        );
        kassert_eq!(r.client.encoder.batch().0.len(), queued_before);
        // Drain everything back out cleanly.
        let _ = r.drain_peer()?;
        r.client.flush().map_err(|_| "drain flush")?;
        let _ = r.drain_peer()?;

        // C6: a fault during type/key (peer hung up) finishes BOTH the running type/key
        // request and any pending focused_requests with Failed("client disconnected").
        super::super::close(&*r.peer);
        let (focus_req, focus_reply) = crate::ui::Request::new(node, Action::Focus);
        let (type_req, type_reply) = crate::ui::Request::new(node, Action::Type(String::from("a")));
        let _ = desktop.push_request(r.window(sid).id(), focus_req);
        let _ = desktop.push_request(r.window(sid).id(), type_req);
        kassert!(matches!(r.client.service(), Err(Fault::Closed("hangup"))));
        kassert!(
            matches!(focus_reply.take(), Some(crate::ui::Answer::Ran(Served::Failed(m))) if m == "client disconnected")
        );
        kassert!(
            matches!(type_reply.take(), Some(crate::ui::Answer::Ran(Served::Failed(m))) if m == "client disconnected")
        );

        // C7: keymap sends per connection are capped at 16 even when releasing keyboards.
        let mut rcap = Rig::new(Hub::new(Desktop::without_screen()), 2)?;
        let cap_seat = rcap.bind_seat(5).map_err(|_| "cap seat")?;
        for _ in 0..16 {
            let k = rcap.id();
            rcap.request(cap_seat, 1, &[k])?;
            rcap.request(k, 0, &[])?;
            rcap.client.flush().map_err(|_| "cap flush")?;
            let _ = rcap.drain_peer()?;
        }
        let k17 = rcap.id();
        kassert!(matches!(
            rcap.send(cap_seat, 1, &[k17]),
            Err(Fault::Protocol(e)) if e.interface == "wl_display" && e.code == 2 && e.message == "too many Wayland keymaps"
        ));
        Ok(())
    }
);

crate::ktest!(
    fn wayland_unmap_clears_title_and_app_id() {
        let desktop = Desktop::without_screen();
        let mut r = Rig::new(Hub::new(desktop), 1)?;
        let (sid, top, _) = r.map().map_err(|_| "map")?;
        let State::Surface(s) = &r.client.states[&sid] else { return Err("surface") };
        let xdg = s.xdg.ok_or("xdg")?;
        r.text(top, 2, "Title A").map_err(|_| "set title")?;
        r.text(top, 3, "app-a").map_err(|_| "set app id")?;
        kassert_eq!(&*r.window(sid).title(), "Title A");

        // Null-buffer unmap clears title and app id; remap with neither shows "wayland".
        r.request(sid, 1, &[0, 0, 0])?;
        r.request(sid, 6, &[])?;
        r.request(sid, 6, &[])?;
        let serial = r.client.configures.back().ok_or("configure")?.0;
        r.request(xdg, 4, &[serial])?;
        let (_, buffer, _) = r.buffer(4, 4).map_err(|_| "buffer")?;
        r.request(sid, 1, &[buffer, 0, 0])?;
        r.request(sid, 6, &[])?;
        kassert_eq!(&*r.window(sid).title(), "wayland");
        let State::Surface(s) = &r.client.states[&sid] else { return Err("surface") };
        let (_, node) = r.window(sid).published_node(s.node.get()).ok_or("node")?;
        kassert_eq!(node.name(), "surface");

        // xdg_toplevel.destroy also clears title and app id.
        r.text(top, 2, "Title B").map_err(|_| "set title B")?;
        r.text(top, 3, "app-b").map_err(|_| "set app B")?;
        kassert_eq!(&*r.window(sid).title(), "Title B");
        r.request(top, 0, &[])?;
        let top2 = r.id();
        r.request(xdg, 1, &[top2])?;
        r.request(sid, 6, &[])?;
        let serial = r.client.configures.back().ok_or("configure2")?.0;
        r.request(xdg, 4, &[serial])?;
        r.request(sid, 1, &[buffer, 0, 0])?;
        r.request(sid, 6, &[])?;
        kassert_eq!(&*r.window(sid).title(), "wayland");
        Ok(())
    }
);

crate::ktest!(
    fn wayland_modifiers_precede_nonmodifier_keys() {
        // Mutant: always send key before modifiers (5281291b's seat_key).
        // The mirror leaves last_mods=0, then routes A with Shift: its level must be 1.
        use lumen_input::{KeyAction, KeyCode, KeyEvent, Mods};
        for release_first in [false, true] {
            let d = Desktop::without_screen();
            d.resume_for_test();
            let mut r = Rig::new(Hub::new(d.clone()), 1)?;
            let seat = r.bind_seat(5).map_err(|_| "seat")?;
            let kbd = r.id();
            r.request(seat, 1, &[kbd])?;
            r.map().map_err(|_| "map")?;
            r.client.service().map_err(|_| "focus")?;
            let key = |code, action, mods| KeyEvent { code, action, mods, altgr_composed: false, after_drop: false };
            d.deliver_key_for_test(key(KeyCode::LShift, KeyAction::Press { text: None }, Mods::NONE.with_shift()));
            r.client.service().map_err(|_| "shift")?;
            if release_first {
                d.deliver_key_for_test(key(KeyCode::LShift, KeyAction::Release, Mods::NONE));
                r.client.service().map_err(|_| "shift release")?;
            }
            r.client.service().map_err(|_| "unrelated service")?;
            d.deliver_key_for_test(key(KeyCode::A, KeyAction::Press { text: Some('A') }, Mods::NONE.with_shift()));
            r.client.service().map_err(|_| "a")?;
            let events = decode_wire_events(r.client.encoder.batch().0);
            let at = events.iter().position(|e| e.0 == kbd && e.1 == 3 && e.2[2..] == [30, 1]).ok_or("A down")?;
            let mods = events[..at].iter().rev().find(|e| e.0 == kbd && e.1 == 4).ok_or("modifiers before A")?;
            kassert_eq!(mods.2[1], 1);
            // Modifier key ordering remains key -> modifiers.
            let at = events.iter().position(|e| e.0 == kbd && e.1 == 3 && e.2[2..] == [42, 1]).ok_or("Shift down")?;
            kassert_eq!(events[at + 1].1, 4);
            kassert_eq!(events[at + 1].2[1], 1);
        }
        Ok(())
    }
);

crate::ktest!(
    fn wayland_focus_captures_logo_and_keyboard_bind_state() {
        // Mutants: don't capture routed logo on FocusGained; get_keyboard resets last_mods.
        use lumen_input::{KeyAction, KeyCode, KeyEvent, Mods};
        let d = Desktop::without_screen();
        d.resume_for_test();
        let mut r = Rig::new(Hub::new(d.clone()), 1)?;
        let seat = r.bind_seat(5).map_err(|_| "seat")?;
        let kbd = r.id();
        r.request(seat, 1, &[kbd])?;
        let (sid, _, _) = r.map().map_err(|_| "map")?;
        r.client.service().map_err(|_| "init")?;
        let other = d.open_window("other", 8, 8, crate::desktop::Focus::Take).map_err(|_| "other")?;
        r.client.service().map_err(|_| "leave")?;
        let key = |code, action| KeyEvent { code, action, mods: Mods::NONE, altgr_composed: false, after_drop: false };
        d.deliver_key_for_test(key(KeyCode::LWin, KeyAction::Press { text: None }));
        d.deliver_key_for_test(key(KeyCode::RWin, KeyAction::Press { text: None }));
        d.deliver_key_for_test(key(KeyCode::LWin, KeyAction::Release));
        d.focus(r.window(sid).id());
        // A later routed release must not rewrite the already queued focus gain.
        d.deliver_key_for_test(key(KeyCode::RWin, KeyAction::Release));
        r.clear();
        r.client.service().map_err(|_| "enter and unpaired logo release")?;
        let events = decode_wire_events(r.client.encoder.batch().0);
        let mods: Vec<_> = events.iter().filter(|e| e.0 == kbd && e.1 == 4).map(|e| e.2[1]).collect();
        kassert_eq!(mods, vec![64, 0]);
        kassert!(!events.iter().any(|e| e.0 == kbd && e.1 == 3));
        d.deliver_key_for_test(KeyEvent {
            mods: Mods::NONE.with_shift(),
            ..key(KeyCode::LShift, KeyAction::Press { text: None })
        });
        r.client.service().map_err(|_| "shift")?;
        r.clear();
        let late = r.id();
        r.request(seat, 1, &[late])?;
        let events = decode_wire_events(r.client.encoder.batch().0);
        kassert!(events.iter().any(|e| e.0 == late && e.1 == 1));
        kassert!(events.iter().any(|e| e.0 == late && e.1 == 4 && e.2[1] == 1));
        kassert!(!events.iter().any(|e| e.0 == kbd && e.1 == 4));
        drop(other);
        Ok(())
    }
);

crate::ktest!(
    fn wayland_type_held_key_shift_restore_and_256() {
        // Mutants: skip held strokes; use base=(0,0); MAX_TYPE_CHARS=255.
        use lumen_input::{KeyAction, KeyCode, KeyEvent, Mods};
        use lumen_ui::{Action, Served};
        let d = Desktop::without_screen();
        d.resume_for_test();
        let mut r = Rig::new(Hub::new(d.clone()), 1)?;
        let seat = r.bind_seat(5).map_err(|_| "seat")?;
        let kbd = r.id();
        r.request(seat, 1, &[kbd])?;
        let (sid, _, _) = r.map().map_err(|_| "map")?;
        r.client.service().map_err(|_| "init")?;
        let State::Surface(s) = &r.client.states[&sid] else { return Err("surface") };
        let node = s.node.get();
        let key = |code, action, mods| KeyEvent { code, action, mods, altgr_composed: false, after_drop: false };
        d.deliver_key_for_test(key(KeyCode::A, KeyAction::Press { text: None }, Mods::NONE));
        r.client.service().map_err(|_| "hold a")?;
        r.clear();
        for action in [Action::Type(String::from("ba")), Action::Key(String::from("a"))] {
            let (req, reply) = crate::ui::Request::new(node, action);
            let _ = d.push_request(r.window(sid).id(), req);
            r.client.service().map_err(|_| "held")?;
            kassert!(matches!(reply.take(), Some(crate::ui::Answer::Ran(Served::Failed(m))) if m == "key held"));
            kassert!(r.client.encoder.batch().0.is_empty());
            kassert!(r.drain_peer()?.0.is_empty());
        }
        d.deliver_key_for_test(key(KeyCode::A, KeyAction::Release, Mods::NONE));
        d.deliver_key_for_test(key(KeyCode::LShift, KeyAction::Press { text: None }, Mods::NONE.with_shift()));
        r.client.service().map_err(|_| "hold Shift")?;
        r.clear();
        let (req, reply) = crate::ui::Request::new(node, Action::Type(String::from("a")));
        let _ = d.push_request(r.window(sid).id(), req);
        r.client.service().map_err(|_| "type a")?;
        kassert!(matches!(reply.take(), Some(crate::ui::Answer::Ran(Served::Row { .. }))));
        let events = decode_wire_events(&r.drain_peer()?.0);
        let mods: Vec<_> = events.iter().filter(|e| e.0 == kbd && e.1 == 4).map(|e| e.2[1]).collect();
        kassert_eq!(mods, vec![0, 1]);
        d.deliver_key_for_test(key(KeyCode::LShift, KeyAction::Release, Mods::NONE));
        r.client.service().map_err(|_| "release Shift")?;
        r.clear();
        let (req, reply) = crate::ui::Request::new(node, Action::Type("a".repeat(256)));
        let _ = d.push_request(r.window(sid).id(), req);
        r.client.service().map_err(|_| "256 chars")?;
        kassert!(matches!(reply.take(), Some(crate::ui::Answer::Ran(Served::Row { .. }))));
        let events = decode_wire_events(&r.drain_peer()?.0);
        kassert_eq!(events.iter().filter(|e| e.0 == kbd && e.1 == 3).count(), 512);
        Ok(())
    }
);

impl Rig {
    /// Fill the socket to EAGAIN, then leave at most `room` bytes in the encoder.
    /// Twelve-byte delete_id events make the remaining room fall within 11 bytes of it.
    fn leave_encoder_room(&mut self, room: usize) -> core::result::Result<(), &'static str> {
        let filler = "x".repeat(120);
        loop {
            self.client
                .encoder
                .event(self.client.decoder.objects(), 1, 0, no_fd_args(vec![A::Object(1), A::Uint(3), string(&filler)]))
                .map_err(|_| "fill socket event")?;
            let before = self.client.encoder.batch().0.len();
            self.client.flush().map_err(|_| "fill socket flush")?;
            if self.client.encoder.batch().0.len() == before {
                break;
            }
        }
        while self.client.encoder.available_bytes() > room {
            self.client
                .encoder
                .event(self.client.decoder.objects(), 1, 1, no_fd_args(vec![A::Uint(999)]))
                .map_err(|_| "fill encoder")?;
        }
        kassert!(self.client.encoder.available_bytes() > room - 12);
        Ok(())
    }
}

crate::ktest!(
    fn wayland_type_room_terms_and_partial_count() {
        // Mutants: omit mod_count, change_mods, need_enter, or the 16-byte leave;
        // return generic "client buffer full" instead of reporting the completed count.
        use lumen_input::{KeyAction, KeyCode, KeyEvent, Mods};
        use lumen_ui::{Action, Served};
        for case in 0..4 {
            let d = Desktop::without_screen();
            d.resume_for_test();
            let mut r = Rig::new(Hub::new(d.clone()), 1)?;
            let seat = r.bind_seat(5).map_err(|_| "seat")?;
            let kbd = r.id();
            r.request(seat, 1, &[kbd])?;
            let (sid, _, _) = r.map().map_err(|_| "map")?;
            r.client.service().map_err(|_| "init")?;
            let State::Surface(s) = &r.client.states[&sid] else { return Err("surface") };
            let node = s.node.get();
            let (text, room, completed, bytes) = match case {
                0 => {
                    d.deliver_key_for_test(KeyEvent {
                        code: KeyCode::CapsLock,
                        action: KeyAction::Release,
                        mods: Mods::NONE.with_capslock(),
                        altgr_composed: false,
                        after_drop: false,
                    });
                    r.client.service().map_err(|_| "caps")?;
                    // True need=152, missing mod_count=104, missing change_mods=96.
                    ("A", 128, 0, 0)
                }
                1 => {
                    d.interrupt_for_test(lumen_wm::Interruption::KeyGap);
                    r.client.service().map_err(|_| "Lost")?;
                    // True need=96 (enter + modifiers + stroke), mutant=48.
                    ("a", 80, 0, 0)
                }
                2 => {
                    let (other, _, _) = r.map().map_err(|_| "other map")?;
                    r.client.service().map_err(|_| "other service")?;
                    // Reproduce surface queues drained out of focus order: another surface
                    // has entered while this surface's focused flag still names its old focus.
                    r.client.seat_keyboard_enter(other, (0, 0), 0).map_err(|_| "other enter")?;
                    // True need=112, mutant omitting leave=96.
                    ("a", 108, 0, 0)
                }
                _ => ("aaa", 128, 2, 96),
            };
            r.clear();
            r.leave_encoder_room(room)?;
            let before = r.client.encoder.batch().0.len();
            let (req, reply) = crate::ui::Request::new(node, Action::Type(String::from(text)));
            let _ = d.push_request(r.window(sid).id(), req);
            r.client.service().map_err(|_| "room check must not fault")?;
            kassert!(matches!(reply.take(), Some(crate::ui::Answer::Ran(Served::Failed(m)))
                if m == format!("client buffer full after {completed} characters")));
            kassert_eq!(r.client.encoder.batch().0.len(), before + bytes);
        }
        Ok(())
    }
);

// W4 exercises the actual wire dispatcher, copied pixels and present sequence.
impl Rig {
    fn bind_w4(&mut self, name: u32) -> Result<u32> {
        let (interface, version) = GLOBALS[(name - 1) as usize];
        let id = self.id();
        let mut body = name.to_le_bytes().to_vec();
        body.extend(wire_string(interface.name));
        body.extend(version.to_le_bytes());
        body.extend(id.to_le_bytes());
        self.raw(2, 0, body, vec![])?;
        Ok(id)
    }
    fn plain_surface(&mut self) -> Result<u32> {
        let id = self.id();
        self.send(3, 0, &[id])?;
        Ok(id)
    }
    fn sub(&mut self, manager: u32, sid: u32, parent: u32) -> Result<u32> {
        let id = self.id();
        self.send(manager, 1, &[id, sid, parent])?;
        Ok(id)
    }
    fn solid(&mut self, pixel: u32, argb: bool) -> Result<(u32, Arc<dyn lumen_vfs::VfsInode>)> {
        let (pool, mut buffer, inode) = self.buffer(4, 4)?;
        inode
            .write_at(0, &[pixel; 16].iter().flat_map(|p| p.to_le_bytes()).collect::<Vec<_>>())
            .map_err(|_| memory("pixels"))?;
        if argb {
            buffer = self.id();
            self.send(pool, 0, &[buffer, 0, 4, 4, 16, 0])?;
        }
        Ok((buffer, inode))
    }
    fn attach_commit(&mut self, sid: u32, buffer: u32) -> Result<()> {
        self.send(sid, 1, &[buffer, 0, 0])?;
        self.send(sid, 9, &[0, 0, 4, 4])?;
        self.send(sid, 6, &[])
    }
}

crate::ktest!(
    fn wayland_subsurface_sync_desync_caching() {
        let desktop = Desktop::without_screen();
        let mut r = Rig::new(Hub::new(desktop.clone()), 1)?;
        let manager = r.bind_w4(6).map_err(|_| "manager")?;
        let (root, _, _) = r.surface().map_err(|_| "root")?;
        let child = r.plain_surface().map_err(|_| "child")?;
        let sub = r.sub(manager, child, root).map_err(|_| "sub")?;
        let (blue, _) = r.solid(0xff, false).map_err(|_| "blue")?;
        let (red, red_file) = r.solid(0xff0000, false).map_err(|_| "red")?;
        r.attach_commit(root, blue).map_err(|_| "map")?;
        r.clear();
        let cb = r.id();
        r.request(child, 3, &[cb])?;
        r.attach_commit(child, red).map_err(|_| "cache")?;
        kassert_eq!(r.pixel(root, 0, 0), Some(0xff));
        kassert!(!r.events().contains(&(red, 0)));
        desktop.present_for_test();
        r.client.service().map_err(|_| "service")?;
        kassert!(!r.events().contains(&(cb, 0)));
        // Uncommitted null attach must not overwrite the cache being applied.
        r.request(child, 1, &[0, 0, 0])?;
        r.request(root, 6, &[])?;
        kassert_eq!(r.pixel(root, 0, 0), Some(0xff0000));
        kassert!(r.events().contains(&(red, 0)));
        kassert!(!r.events().contains(&(cb, 0)));
        desktop.present_for_test();
        r.client.service().map_err(|_| "present")?;
        kassert!(r.events().contains(&(cb, 0)));
        // A released buffer can change; restacking/parent commits cannot read it again.
        red_file.truncate(0).map_err(|_| "truncate")?;
        r.request(root, 6, &[])?;
        kassert_eq!(r.pixel(root, 0, 0), Some(0xff0000));
        r.request(child, 6, &[])?;
        r.request(sub, 5, &[])?; // set_desync flushes the cached null immediately.
        kassert_eq!(r.pixel(root, 0, 0), Some(0xff));
        let (green, _) = r.solid(0xff00, false).map_err(|_| "green")?;
        let pending_root_cb = r.id();
        r.request(root, 3, &[pending_root_cb])?;
        r.attach_commit(child, green).map_err(|_| "desync")?;
        kassert_eq!(r.pixel(root, 0, 0), Some(0xff00));
        desktop.present_for_test();
        r.client.service().map_err(|_| "child present")?;
        kassert!(!r.events().contains(&(pending_root_cb, 0)));
        r.request(root, 6, &[])?;
        desktop.present_for_test();
        r.client.service().map_err(|_| "root present")?;
        kassert!(r.events().contains(&(pending_root_cb, 0)));
        let grand = r.plain_surface().map_err(|_| "grandchild")?;
        let gs = r.sub(manager, grand, child).map_err(|_| "grand sub")?;
        r.request(gs, 5, &[])?;
        r.request(sub, 4, &[])?; // synchronized ancestor overrides desynchronized child.
        r.attach_commit(grand, blue).map_err(|_| "grand cache")?;
        // The grandchild's link is the synced child's state: it applies
        // with that child's cached commit, at the root's commit.
        r.request(child, 6, &[])?;
        kassert_eq!(r.pixel(root, 0, 0), Some(0xff00));
        r.request(root, 6, &[])?;
        kassert_eq!(r.pixel(root, 0, 0), Some(0xff));
        // A mode request without cached surface state must not act as a commit.
        r.request(gs, 1, &[2, 0])?;
        r.request(sub, 5, &[])?;
        r.request(sub, 5, &[])?;
        kassert_eq!(r.pixel(root, 0, 0), Some(0xff));
        r.request(child, 6, &[])?;
        kassert_eq!(r.pixel(root, 0, 0), Some(0xff00));
        kassert_eq!(r.pixel(root, 2, 0), Some(0xff));
        Ok(())
    }
);

crate::ktest!(
    fn wayland_subsurface_bad_parent_and_detached_caps() {
        let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
        let manager = r.bind_w4(6).map_err(|_| "manager")?;
        let root = r.plain_surface().map_err(|_| "root")?;
        let child = r.plain_surface().map_err(|_| "child")?;
        r.sub(manager, child, root).map_err(|_| "sub")?;
        kassert!(
            matches!(r.sub(manager, root, child), Err(Fault::Protocol(e)) if e.interface=="wl_subcompositor" && e.code==1)
        );
        // Use fresh connections after fatal protocol errors (new_id reservations remain live).
        let mut r = Rig::new(Hub::new(Desktop::without_screen()), 2)?;
        let manager = r.bind_w4(6).map_err(|_| "manager")?;
        let root = r.plain_surface().map_err(|_| "root")?;
        for _ in 0..16 {
            let child = r.plain_surface().map_err(|_| "child")?;
            r.sub(manager, child, root).map_err(|_| "sixteen")?;
        }
        let child = r.plain_surface().map_err(|_| "child")?;
        kassert!(matches!(r.sub(manager, child, root), Err(Fault::Protocol(e)) if e.object_id==1 && e.code==2));
        let mut r = Rig::new(Hub::new(Desktop::without_screen()), 3)?;
        let manager = r.bind_w4(6).map_err(|_| "manager")?;
        let root = r.plain_surface().map_err(|_| "root")?;
        let mut tail = root;
        for _ in 0..4 {
            let child = r.plain_surface().map_err(|_| "child")?;
            r.sub(manager, child, tail).map_err(|_| "depth four")?;
            tail = child;
        }
        let new_root = r.plain_surface().map_err(|_| "new root")?;
        // Attaching a pre-grown detached tree must include the entire descendant depth.
        kassert!(
            matches!(r.sub(manager, root, new_root), Err(Fault::Protocol(e)) if e.code==2 && e.message=="subsurface tree exceeds depth 4")
        );
        Ok(())
    }
);

crate::ktest!(
    fn wayland_subsurface_stacking_position_alpha_and_destroy() {
        let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
        let manager = r.bind_w4(6).map_err(|_| "manager")?;
        let (root, _, _) = r.surface().map_err(|_| "root")?;
        let a = r.plain_surface().map_err(|_| "a")?;
        let b = r.plain_surface().map_err(|_| "b")?;
        let sa = r.sub(manager, a, root).map_err(|_| "sa")?;
        let sb = r.sub(manager, b, root).map_err(|_| "sb")?;
        let (blue, _) = r.solid(0xff, false).map_err(|_| "blue")?;
        let (red, _) = r.solid(0xff0000, false).map_err(|_| "red")?;
        let (green, _) = r.solid(0x80008000, true).map_err(|_| "alpha")?;
        r.attach_commit(a, red).map_err(|_| "a commit")?;
        r.attach_commit(b, green).map_err(|_| "b commit")?;
        r.attach_commit(root, blue).map_err(|_| "root commit")?;
        kassert_eq!(r.pixel(root, 0, 0), Some(0x7f8000));
        kassert_eq!(r.client.counters.memory.load(Ordering::Acquire), 16 * 4 * 5);
        r.request(sb, 3, &[a])?; // below sibling is double-buffered.
        kassert_eq!(r.pixel(root, 0, 0), Some(0x7f8000));
        r.request(root, 6, &[])?;
        kassert_eq!(r.pixel(root, 0, 0), Some(0xff0000));
        r.request(sb, 2, &[a])?;
        r.request(sb, 1, &[2, 0])?;
        r.request(root, 6, &[])?;
        kassert_eq!(r.pixel(root, 0, 0), Some(0xff0000));
        kassert_eq!(r.pixel(root, 2, 0), Some(0x7f8000));
        r.request(sa, 3, &[root])?;
        r.request(root, 6, &[])?;
        kassert_eq!(r.pixel(root, 0, 0), Some(0xff));
        kassert_eq!(r.pixel(root, 2, 0), Some(0x00807f));
        r.request(sb, 0, &[])?;
        kassert_eq!(r.pixel(root, 2, 0), Some(0xff));
        r.request(a, 0, &[])?; // surface destruction removes the tree link too.
        r.request(root, 6, &[])?;
        kassert_eq!(r.pixel(root, 0, 0), Some(0xff));
        Ok(())
    }
);

crate::ktest!(
    fn wayland_decoration_configure_order_and_errors() {
        let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
        let manager = r.bind_w4(8).map_err(|_| "manager")?;
        let surface = r.plain_surface().map_err(|_| "surface")?;
        let xdg = r.id();
        r.request(5, 2, &[xdg, surface])?;
        let top = r.id();
        r.request(xdg, 1, &[top])?;
        let decoration = r.id();
        r.request(manager, 1, &[decoration, top])?;
        r.request(decoration, 1, &[1])?; // client-side preference is overridden.
        r.clear();
        r.request(surface, 6, &[])?;
        let ev = decode_wire_events(r.client.encoder.batch().0);
        let at = ev.iter().position(|e| e.0 == top && e.1 == 0).ok_or("toplevel configure")?;
        kassert_eq!(ev[at + 1].clone(), (decoration, 0, vec![2]));
        kassert_eq!(ev[at + 2].0, xdg);
        // Mutant: set_mode/unset_mode after configure do not send a new triplet.
        for (op, args) in [(1, vec![2]), (2, vec![])] {
            r.clear();
            r.request(decoration, op, &args)?;
            kassert_eq!(r.events(), vec![(top, 0), (decoration, 0), (xdg, 0)]);
        }
        let second = r.id();
        kassert!(
            matches!(r.send(manager, 1, &[second,top]), Err(Fault::Protocol(e)) if e.object_id==second && e.code==1)
        );
        let mut r = Rig::new(Hub::new(Desktop::without_screen()), 2)?;
        let manager = r.bind_w4(8).map_err(|_| "manager")?;
        let (_, top, _) = r.map().map_err(|_| "map")?;
        let decoration = r.id();
        kassert!(
            matches!(r.send(manager, 1, &[decoration,top]), Err(Fault::Protocol(e)) if e.object_id==decoration && e.code==0)
        );
        Ok(())
    }
);

crate::ktest!(
    fn wayland_data_device_stub_never_offers() {
        let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
        let manager = r.bind_w4(7).map_err(|_| "manager")?;
        let seat = r.bind_seat(5).map_err(|_| "seat")?;
        let source = r.id();
        r.request(manager, 0, &[source])?;
        let device = r.id();
        r.request(manager, 1, &[device, seat])?;
        r.clear();
        r.raw(source, 0, wire_string("text/plain"), vec![]).map_err(|_| "offer")?;
        r.request(source, 2, &[1])?;
        r.request(device, 1, &[source, 1])?;
        r.request(device, 1, &[0, 2])?;
        // Mutant: replacing a selection fails to cancel the previous source.
        kassert_eq!(r.events(), vec![(source, 2)]);
        let origin = r.plain_surface().map_err(|_| "drag origin")?;
        r.clear();
        r.request(device, 0, &[source, origin, 0, 3])?;
        // Mutant: start_drag remains a silent no-op.
        kassert_eq!(r.events(), vec![(source, 2)]);
        r.clear();
        r.request(device, 0, &[0, origin, 0, 4])?;
        kassert!(r.events().is_empty());
        // Mutant: destroying the selection source does not clear self.selection.
        r.request(device, 1, &[source, 5])?;
        r.request(source, 1, &[])?;
        let replacement = r.id();
        r.request(manager, 0, &[replacement])?;
        r.clear();
        r.request(device, 1, &[replacement, 6])?;
        kassert!(r.events().is_empty());
        r.request(device, 2, &[])?;
        kassert!(r.client.decoder.objects().get(device).is_none());
        kassert!(r.client.decoder.objects().get(source).is_none());
        Ok(())
    }
);

crate::ktest!(
    fn wayland_seat_preserves_order_across_surfaces() {
        use lumen_input::{KeyAction, KeyCode, KeyEvent, Mods};
        let desktop = Desktop::without_screen();
        desktop.resume_for_test();
        let mut r = Rig::new(Hub::new(desktop.clone()), 1)?;
        let seat = r.bind_seat(5).map_err(|_| "seat")?;
        let kbd = r.id();
        r.request(seat, 1, &[kbd])?;
        let (a, _, _) = r.map().map_err(|_| "a")?;
        let (b, _, _) = r.map().map_err(|_| "b")?;
        r.client.service().map_err(|_| "initial focus")?;
        r.clear();
        for (sid, code) in [(b, KeyCode::B), (a, KeyCode::A), (b, KeyCode::C)] {
            desktop.focus(r.window(sid).id());
            for action in [KeyAction::Press { text: None }, KeyAction::Release] {
                desktop.deliver_key_for_test(KeyEvent {
                    code,
                    action,
                    mods: Mods::NONE,
                    altgr_composed: false,
                    after_drop: false,
                });
            }
        }
        r.client.service().map_err(|_| "interleaved events")?;
        let mut focused = a;
        let mut keys = Vec::new();
        for (id, op, words) in decode_wire_events(r.client.encoder.batch().0) {
            if id != kbd {
                continue;
            }
            if op == 1 {
                focused = words[1];
            }
            if op == 3 {
                keys.push((focused, words[2], words[3]));
            }
        }
        kassert_eq!(keys, vec![(b, 48, 1), (b, 48, 0), (a, 30, 1), (a, 30, 0), (b, 46, 1), (b, 46, 0)]);
        Ok(())
    }
);

crate::ktest!(
    fn wayland_seat_pointer_and_modifier_snapshots_across_surfaces() {
        // Mutants: drain by surface id instead of global order; read inner.focus_mods
        // instead of the queued focus snapshot after subsequent focus/key routing.
        use lumen_input::{Buttons, KeyAction, KeyCode, KeyEvent, Mods};
        use lumen_wm::Pointer;
        let desktop = Desktop::without_screen();
        desktop.resume_for_test();
        let mut r = Rig::new(Hub::new(desktop.clone()), 1)?;
        let seat = r.bind_seat(5).map_err(|_| "seat")?;
        let pointer = r.id();
        let keyboard = r.id();
        r.request(seat, 0, &[pointer])?;
        r.request(seat, 1, &[keyboard])?;
        let (a, _, _) = r.map().map_err(|_| "a")?;
        let (b, _, _) = r.map().map_err(|_| "b")?;
        // Large enough to overlap at the desktop's staggered placements; B is above A.
        let (_, large, _) = r.buffer(128, 128).map_err(|_| "large")?;
        r.attach_commit(a, large).map_err(|_| "resize a")?;
        r.attach_commit(b, large).map_err(|_| "resize b")?;
        // A client's later windows open without the focus (Focus::Keep), so B
        // starts below A: raise it, so the pointer's path really crosses B to A.
        desktop.focus(r.window(b).id());
        r.client.service().map_err(|_| "raise b")?;
        let ra = desktop.client_rect_for_test(r.window(a).id()).ok_or("a rect")?;
        let rb = desktop.client_rect_for_test(r.window(b).id()).ok_or("b rect")?;
        // The start point is in B; the end point is in A and outside B.
        kassert!(rb.contains(rb.x() + 2, rb.y() + 2) && !rb.contains(ra.x() + 1, ra.y() + 1));
        desktop.pointer_for_test(Pointer::at(rb.x() + 1, rb.y() + 1, Buttons::NONE));
        r.client.service().map_err(|_| "initial enter")?;
        r.clear();
        desktop.pointer_for_test(Pointer::at(rb.x() + 2, rb.y() + 2, Buttons::NONE));
        desktop.pointer_for_test(Pointer::at(ra.x() + 1, ra.y() + 1, Buttons::NONE));
        r.client.service().map_err(|_| "B to A in one pass")?;
        let transitions: Vec<_> = decode_wire_events(r.client.encoder.batch().0)
            .into_iter()
            .filter(|(id, op, _)| *id == pointer && matches!(op, 0 | 1))
            .map(|(_, op, words)| (op, words[1]))
            .collect();
        kassert_eq!(transitions, vec![(1, b), (0, a)]);
        kassert_eq!(r.client.seat.pointer_surface(), Some(a));
        r.clear();
        desktop.focus(r.window(b).id());
        desktop.deliver_key_for_test(KeyEvent {
            code: KeyCode::LShift,
            action: KeyAction::Press { text: None },
            mods: Mods::NONE.with_shift(),
            altgr_composed: false,
            after_drop: false,
        });
        desktop.focus(r.window(a).id()); // first A snapshot carries Shift
        desktop.deliver_key_for_test(KeyEvent {
            code: KeyCode::LShift,
            action: KeyAction::Release,
            mods: Mods::NONE,
            altgr_composed: false,
            after_drop: false,
        });
        desktop.focus(r.window(b).id());
        desktop.focus(r.window(a).id()); // latest inner.focus_mods for A is now NONE
        r.client.service().map_err(|_| "focus snapshots")?;
        let events = decode_wire_events(r.client.encoder.batch().0);
        let at =
            events.iter().position(|(id, op, words)| *id == keyboard && *op == 1 && words[1] == a).ok_or("A enter")?;
        kassert_eq!(events[at + 1].0, keyboard);
        kassert_eq!(events[at + 1].1, 4);
        kassert_eq!(events[at + 1].2[1], 1); // depressed Shift
        Ok(())
    }
);

crate::ktest!(
    fn wayland_subsurface_destroyed_role_is_inert_after_id_reuse() {
        // Mutants: retain State::Subsurface after surface destruction; scan role
        // objects by bare surface id; old role destroy detaches the reused surface.
        let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
        let manager = r.bind_w4(6).map_err(|_| "manager")?;
        let (root, _, _) = r.surface().map_err(|_| "root")?;
        let child = r.plain_surface().map_err(|_| "child")?;
        let old = r.sub(manager, child, root).map_err(|_| "old role")?;
        r.request(child, 0, &[])?;
        r.request(3, 0, &[child])?;
        let new = r.sub(manager, child, root).map_err(|_| "new role")?;
        let (blue, _) = r.solid(0xff, false).map_err(|_| "blue")?;
        let (red, _) = r.solid(0xff0000, false).map_err(|_| "red")?;
        r.request(new, 1, &[2, 0])?;
        r.attach_commit(child, red).map_err(|_| "child")?;
        r.attach_commit(root, blue).map_err(|_| "root")?;
        r.request(old, 1, &[0, 0])?; // inert even with a live new surface of this id
        r.request(old, 4, &[])?;
        r.request(old, 0, &[])?;
        r.request(root, 6, &[])?;
        kassert_eq!(r.pixel(root, 0, 0), Some(0xff));
        kassert_eq!(r.pixel(root, 2, 0), Some(0xff0000));
        kassert!(matches!(&r.client.states[&child], State::Surface(s) if s.sub.is_some()));
        Ok(())
    }
);

crate::ktest!(
    fn wayland_desync_flushes_cached_grandchild_without_child_cache() {
        // Mutant: require the child's own cache before flushing its descendants.
        let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
        let manager = r.bind_w4(6).map_err(|_| "manager")?;
        let (root, _, _) = r.surface().map_err(|_| "root")?;
        let child = r.plain_surface().map_err(|_| "child")?;
        let cs = r.sub(manager, child, root).map_err(|_| "child role")?;
        let grand = r.plain_surface().map_err(|_| "grand")?;
        let gs = r.sub(manager, grand, child).map_err(|_| "grand role")?;
        let (blue, _) = r.solid(0xff, false).map_err(|_| "blue")?;
        let (red, _) = r.solid(0xff0000, false).map_err(|_| "red")?;
        r.attach_commit(child, blue).map_err(|_| "child buffer")?;
        r.attach_commit(root, blue).map_err(|_| "root buffer")?;
        r.request(gs, 5, &[])?;
        r.attach_commit(grand, red).map_err(|_| "grand cache")?;
        kassert_eq!(r.pixel(root, 0, 0), Some(0xff));
        r.request(cs, 5, &[])?;
        kassert_eq!(r.pixel(root, 0, 0), Some(0xff0000));
        Ok(())
    }
);

crate::ktest!(
    fn wayland_argb_direct_damage_and_late_child_seed() {
        // Mutants: copy every ARGB root; composite/commit twice; copy full damage;
        // omit first-child seed or its opaque alpha.
        let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
        let manager = r.bind_w4(6).map_err(|_| "manager")?;
        let (root, _, _) = r.surface().map_err(|_| "root")?;
        let (blue, _) = r.solid(0xff, false).map_err(|_| "blue")?;
        r.attach_commit(root, blue).map_err(|_| "map")?;
        let (argb, _) = r.solid(0x80ff0000, true).map_err(|_| "argb")?;
        let before = r.window(root).commit_seq_for_test();
        r.request(root, 1, &[argb, 0, 0])?;
        r.request(root, 9, &[0, 0, 1, 1])?;
        r.request(root, 6, &[])?;
        kassert_eq!(r.window(root).commit_seq_for_test(), before + 1);
        kassert_eq!(r.pixel(root, 0, 0), Some(0xff0000));
        kassert_eq!(r.pixel(root, 3, 3), Some(0xff));
        kassert!(matches!(&r.client.states[&root], State::Surface(s) if s.copy.is_none()));
        kassert_eq!(r.client.counters.memory.load(Ordering::Acquire), 128);
        let child = r.plain_surface().map_err(|_| "child")?;
        let role = r.sub(manager, child, root).map_err(|_| "role")?;
        r.request(role, 3, &[root])?; // child below root must not show through the seed
        let (green, _) = r.solid(0xff00, false).map_err(|_| "green")?;
        r.attach_commit(child, green).map_err(|_| "child pixels")?;
        r.request(root, 6, &[])?;
        kassert_eq!(r.pixel(root, 0, 0), Some(0xff0000));
        kassert_eq!(r.pixel(root, 3, 3), Some(0xff));
        // A later partial ARGB attach reads only its damage into the seeded copy.
        r.request(root, 1, &[argb, 0, 0])?;
        r.request(root, 9, &[0, 0, 1, 1])?;
        r.request(root, 6, &[])?;
        kassert_eq!(r.pixel(root, 3, 3), Some(0xff));
        Ok(())
    }
);

crate::ktest!(
    fn wayland_composite_batch_damage_and_root_callback_sequence() {
        // Mutants: compose per message/all roots/full window; reassign A's callbacks
        // to B's newest sequence rather than keeping A's own composite sequence.
        let desktop = Desktop::without_screen();
        let mut r = Rig::new(Hub::new(desktop.clone()), 1)?;
        let manager = r.bind_w4(6).map_err(|_| "manager")?;
        let (a, _, _) = r.surface().map_err(|_| "a")?;
        let child = r.plain_surface().map_err(|_| "child")?;
        let sub = r.sub(manager, child, a).map_err(|_| "sub")?;
        let (blue, _) = r.solid(0xff, false).map_err(|_| "blue")?;
        r.attach_commit(a, blue).map_err(|_| "a pixels")?;
        r.request(sub, 5, &[])?;
        let (_, pixel, inode) = r.buffer(1, 1).map_err(|_| "small buffer")?;
        inode.write_at(0, &0xff0000u32.to_le_bytes()).map_err(|_| "red")?;
        r.attach_commit(child, pixel).map_err(|_| "small child")?;
        let before = r.window(a).commit_seq_for_test();
        if let State::Surface(s) = r.client.states.get_mut(&a).ok_or("a")? {
            s.mapped.as_mut().ok_or("mapped")?.handle.surface_mut().row_mut(3)[3] = 0x123456;
        }
        let mut batch = Vec::new();
        for _ in 0..2 {
            for (op, words) in [(1u16, vec![pixel, 0, 0]), (9, vec![0, 0, 1, 1]), (6, vec![])] {
                batch.extend_from_slice(&child.to_le_bytes());
                batch.extend_from_slice(&(((8 + words.len() as u32 * 4) << 16) | u32::from(op)).to_le_bytes());
                batch.extend(words.iter().flat_map(|w| w.to_le_bytes()));
            }
        }
        r.client.receive(&batch, vec![]).map_err(|_| "batch")?;
        kassert_eq!(r.window(a).commit_seq_for_test(), before + 1);
        kassert_eq!(r.pixel(a, 3, 3), Some(0x123456));
        let cb = r.id();
        r.request(a, 3, &[cb])?;
        r.request(a, 6, &[])?;
        let a_sequence = r.window(a).commit_seq_for_test();
        desktop.present_for_test();
        let (b, _, _) = r.surface().map_err(|_| "b")?;
        let bc = r.plain_surface().map_err(|_| "b child")?;
        r.sub(manager, bc, b).map_err(|_| "b sub")?;
        for _ in 0..3 {
            r.attach_commit(b, blue).map_err(|_| "b pixels")?;
        }
        kassert_eq!(r.window(a).commit_seq_for_test(), a_sequence);
        // A's own desync child recomposes A after the present: A's callback
        // keeps a_sequence, which is presented, rather than the newer one.
        r.attach_commit(child, pixel).map_err(|_| "a child again")?;
        kassert_eq!(r.window(a).commit_seq_for_test(), a_sequence + 1);
        r.client.service().map_err(|_| "frame")?;
        kassert!(r.events().contains(&(cb, 0)));
        Ok(())
    }
);

crate::ktest!(
    fn wayland_subsurface_role_and_sibling_errors() {
        // Mutants: omit xdg/cursor/sub_role guards; accept self or non-sibling stacking.
        for case in 0..9 {
            use lumen_input::Buttons;
            use lumen_wm::Pointer;
            let desktop = Desktop::without_screen();
            desktop.resume_for_test();
            let mut r = Rig::new(Hub::new(desktop.clone()), 1)?;
            let manager = r.bind_w4(6).map_err(|_| "manager")?;
            let (root, _, _) = r.map().map_err(|_| "root")?;
            let child = r.plain_surface().map_err(|_| "child")?;
            let seat = r.bind_seat(5).map_err(|_| "seat")?;
            let pointer = r.id();
            r.request(seat, 0, &[pointer])?;
            let rect = desktop.client_rect_for_test(r.window(root).id()).ok_or("rect")?;
            desktop.pointer_for_test(Pointer::at(rect.x() + 1, rect.y() + 1, Buttons::NONE));
            r.client.service().map_err(|_| "pointer enter")?;
            let serial = decode_wire_events(r.client.encoder.batch().0)
                .iter()
                .find(|(id, op, _)| *id == pointer && *op == 0)
                .ok_or("enter")?
                .2[0];
            let (got, interface, code) = match case {
                0 => (r.sub(manager, root, child).map(|_| ()), "wl_subcompositor", 0),
                1 => {
                    r.request(pointer, 0, &[serial, child, 0, 0])?;
                    (r.sub(manager, child, root).map(|_| ()), "wl_subcompositor", 0)
                }
                _ => {
                    let role = r.sub(manager, child, root).map_err(|_| "sub")?;
                    match case {
                        2 | 6 => {
                            if case == 6 {
                                r.request(role, 0, &[])?;
                            }
                            let xdg = r.id();
                            (r.send(5, 2, &[xdg, child]), "xdg_wm_base", 0)
                        }
                        3 | 7 => {
                            if case == 7 {
                                r.request(role, 0, &[])?;
                            }
                            (r.send(pointer, 0, &[serial, child, 0, 0]), "wl_pointer", 0)
                        }
                        4 => (r.send(role, 2, &[child]), "wl_subsurface", 0),
                        _ => {
                            let other = r.plain_surface().map_err(|_| "other")?;
                            if case == 8 {
                                let other_root = r.plain_surface().map_err(|_| "other root")?;
                                r.sub(manager, other, other_root).map_err(|_| "other child")?;
                            }
                            (r.send(role, 2, &[other]), "wl_subsurface", 0)
                        }
                    }
                }
            };
            kassert!(matches!(got, Err(Fault::Protocol(e)) if e.interface == interface && e.code == code));
        }
        Ok(())
    }
);

crate::ktest!(
    fn wayland_subsurface_cache_release_and_memory_refunds() {
        // Mutants: skip release of a replaced cached buffer; omit Copy::drop refund;
        // retain copies on null attach, role destroy, surface destroy or root unmap.
        for teardown in 0..4 {
            let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
            let manager = r.bind_w4(6).map_err(|_| "manager")?;
            let (root, _, _) = r.surface().map_err(|_| "root")?;
            let child = r.plain_surface().map_err(|_| "child")?;
            let sub = r.sub(manager, child, root).map_err(|_| "sub")?;
            let (blue, _) = r.solid(0xff, false).map_err(|_| "blue")?;
            let (red, _) = r.solid(0xff0000, false).map_err(|_| "red")?;
            r.clear();
            r.attach_commit(child, blue).map_err(|_| "first cache")?;
            // Mutant: release a cached attach even when Rc::ptr_eq is true.
            r.attach_commit(child, blue).map_err(|_| "same cache")?;
            kassert!(!r.events().contains(&(blue, 0)));
            r.attach_commit(child, red).map_err(|_| "second cache")?;
            kassert_eq!(r.events().iter().filter(|&&e| e == (blue, 0)).count(), 1);
            kassert!(!r.events().contains(&(red, 0)));
            r.attach_commit(root, blue).map_err(|_| "root pixels")?;
            kassert_eq!(r.client.counters.memory.load(Ordering::Acquire), 256);
            match teardown {
                0 => {
                    r.request(child, 1, &[0, 0, 0])?;
                    r.request(child, 6, &[])?;
                    r.request(root, 6, &[])?;
                    kassert_eq!(r.client.counters.memory.load(Ordering::Acquire), 192);
                }
                1 | 2 => {
                    // Mutant: drop_cache is a no-op (buffer and callback leak).
                    let cb = r.id();
                    r.request(child, 3, &[cb])?;
                    r.attach_commit(child, red).map_err(|_| "cache before teardown")?;
                    r.clear();
                    r.request(if teardown == 1 { sub } else { child }, 0, &[])?;
                    kassert_eq!(r.client.counters.memory.load(Ordering::Acquire), 128);
                    kassert!(r.events().contains(&(red, 0)));
                    kassert!(r.client.decoder.objects().get(cb).is_none());
                    if teardown == 1 {
                        kassert!(r.events().contains(&(cb, 0)));
                    }
                }
                _ => {
                    r.request(root, 1, &[0, 0, 0])?;
                    r.request(root, 6, &[])?;
                    kassert_eq!(r.client.counters.memory.load(Ordering::Acquire), 64);
                }
            }
        }
        Ok(())
    }
);

crate::ktest!(
    fn wayland_subsurface_parent_destroy_and_windowless_callbacks() {
        // Mutants: omit parent child-detach loop; skip callbacks for windowless/unmapped roots.
        for mapped in [false, true] {
            let desktop = Desktop::without_screen();
            let mut r = Rig::new(Hub::new(desktop), 1)?;
            let manager = r.bind_w4(6).map_err(|_| "manager")?;
            let (root, roles) = if mapped {
                let (root, xdg, toplevel) = r.surface().map_err(|_| "root")?;
                (root, Some((xdg, toplevel)))
            } else {
                (r.plain_surface().map_err(|_| "root")?, None)
            };
            let child = r.plain_surface().map_err(|_| "child")?;
            let sub = r.sub(manager, child, root).map_err(|_| "sub")?;
            let (blue, _) = r.solid(0xff, false).map_err(|_| "blue")?;
            r.attach_commit(child, blue).map_err(|_| "child pixels")?;
            r.attach_commit(root, blue).map_err(|_| "root pixels")?;
            if mapped {
                r.request(root, 1, &[0, 0, 0])?;
                r.request(root, 6, &[])?;
            }
            r.request(sub, 5, &[])?;
            let cb = r.id();
            r.request(child, 3, &[cb])?;
            r.request(child, 6, &[])?;
            kassert!(r.events().contains(&(cb, 0)));
            // An xdg role object goes first: destroying its wl_surface earlier is
            // W2's "surface destroyed before its role object" error.
            if let Some((xdg, toplevel)) = roles {
                r.request(toplevel, 0, &[])?;
                r.request(xdg, 0, &[])?;
            }
            r.request(root, 0, &[])?;
            kassert!(
                matches!(&r.client.states[&child], State::Surface(s) if s.sub.is_none() && s.copy.is_none() && s.current.is_none())
            );
            kassert_eq!(r.client.counters.memory.load(Ordering::Acquire), 0);
            // Mutant: detach_subsurface does not make the old role inert.
            let (new_root, _, _) = r.surface().map_err(|_| "new root")?;
            let new_role = r.sub(manager, child, new_root).map_err(|_| "reparent")?;
            r.request(new_role, 1, &[2, 3])?;
            r.request(sub, 1, &[5, 5])?;
            r.request(sub, 0, &[])?;
            let (red, _) = r.solid(0xff0000, false).map_err(|_| "red")?;
            r.attach_commit(child, red).map_err(|_| "reparented pixels")?;
            r.attach_commit(new_root, blue).map_err(|_| "new root pixels")?;
            kassert!(matches!(&r.client.states[&child], State::Surface(s) if s.sub.is_some()));
            kassert_eq!(r.pixel(new_root, 0, 0), Some(0xff));
            kassert_eq!(r.pixel(new_root, 2, 3), Some(0xff0000));
        }
        Ok(())
    }
);

crate::ktest!(
    fn wayland_subsurface_position_geometry_and_clipping() {
        // Mutants: apply set_position immediately; omit geometry origin; fail to clip negative x.
        let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
        let manager = r.bind_w4(6).map_err(|_| "manager")?;
        let (root, xdg, _) = r.surface().map_err(|_| "root")?;
        r.request(xdg, 3, &[1, 1, 3, 3])?;
        let child = r.plain_surface().map_err(|_| "child")?;
        let sub = r.sub(manager, child, root).map_err(|_| "sub")?;
        let (blue, _) = r.solid(0xff, false).map_err(|_| "blue")?;
        let (red, _) = r.solid(0xff0000, false).map_err(|_| "red")?;
        r.attach_commit(child, red).map_err(|_| "child pixels")?;
        r.attach_commit(root, blue).map_err(|_| "root pixels")?;
        r.request(sub, 1, &[(-1i32) as u32, 2])?;
        kassert_eq!(r.pixel(root, 0, 0), Some(0xff0000));
        r.request(root, 6, &[])?;
        kassert_eq!(r.pixel(root, 0, 0), Some(0xff));
        kassert_eq!(r.pixel(root, 0, 1), Some(0xff0000));
        kassert_eq!(r.pixel(root, 1, 2), Some(0xff0000));
        kassert_eq!(r.pixel(root, 2, 1), Some(0xff));
        Ok(())
    }
);

crate::ktest!(
    fn wayland_copy_resize_refunds_old_charge_and_hub_cap_refuses() {
        // Mutants: charge resize without subtracting the old copy; omit the hub cap.
        let hub = Hub::new(Desktop::without_screen());
        let mut r = Rig::new(hub.clone(), 1)?;
        let other = Rig::new(hub, 2)?;
        other.client.counters.memory.store(64 * 1024 * 1024 - 64, Ordering::Release);
        let sid = r.plain_surface().map_err(|_| "surface")?;
        r.client
            .with_surface(sid, |c, s| {
                c.ensure_copy(s, 4, 4)?;
                c.ensure_copy(s, 8, 2)?;
                Ok(())
            })
            .map_err(|_| "replacement fits cap")?;
        kassert_eq!(r.client.counters.memory.load(Ordering::Acquire), 64);
        let refused = r.client.with_surface(sid, |c, s| {
            c.ensure_copy(s, 8, 3)?;
            Ok(())
        });
        kassert!(matches!(refused, Err(Fault::Protocol(e)) if e.object_id == 1 && e.code == 2));
        kassert_eq!(r.client.counters.memory.load(Ordering::Acquire), 64);
        other.client.counters.memory.store(0, Ordering::Release);
        r.request(sid, 0, &[])?;
        kassert_eq!(r.client.counters.memory.load(Ordering::Acquire), 0);
        Ok(())
    }
);

crate::ktest!(
    fn wayland_decoration_late_configure_orphaned_and_invalid_mode() {
        // Mutants: omit late configure, orphaned check, or invalid_mode validation/code.
        // Mutant: decoration destroy retains the surface's decoration link.
        let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
        let manager = r.bind_w4(8).map_err(|_| "manager")?;
        let (sid, _, top) = r.surface().map_err(|_| "root")?;
        let decoration = r.id();
        r.request(manager, 1, &[decoration, top])?;
        r.request(decoration, 0, &[])?;
        r.clear();
        r.client.with_surface(sid, |c, s| c.configure(s)).map_err(|_| "configure after destroy")?;
        kassert!(!r.events().contains(&(decoration, 0)));
        r.request(top, 0, &[])?;
        for invalid in [None, Some(0), Some(3)] {
            let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
            let manager = r.bind_w4(8).map_err(|_| "manager")?;
            let (_, xdg, top) = r.surface().map_err(|_| "configured root")?;
            let decoration = r.id();
            r.clear();
            r.request(manager, 1, &[decoration, top])?;
            kassert_eq!(r.events(), vec![(top, 0), (decoration, 0), (xdg, 0)]);
            let fault = if let Some(mode) = invalid { r.send(decoration, 1, &[mode]) } else { r.send(top, 0, &[]) };
            let code = if invalid.is_some() { 3 } else { 2 };
            kassert!(matches!(fault, Err(Fault::Protocol(e)) if e.object_id == decoration && e.code == code));
        }
        Ok(())
    }
);

crate::ktest!(
    fn wayland_synced_grandchild_order_waits_for_parent_commit() {
        // Mutants: apply_children always copies pending order, or walks pending children.
        for add_child in [false, true] {
            let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
            let manager = r.bind_w4(6).map_err(|_| "manager")?;
            let (root, _, _) = r.surface().map_err(|_| "root")?;
            let child = r.plain_surface().map_err(|_| "child")?;
            r.sub(manager, child, root).map_err(|_| "sub")?;
            let a = r.plain_surface().map_err(|_| "a")?;
            let b = r.plain_surface().map_err(|_| "b")?;
            r.sub(manager, a, child).map_err(|_| "a role")?;
            let b_role = r.sub(manager, b, child).map_err(|_| "b role")?;
            let (blue, _) = r.solid(0xff, false).map_err(|_| "blue")?;
            let (red, _) = r.solid(0xff0000, false).map_err(|_| "red")?;
            let (green, _) = r.solid(0xff00, false).map_err(|_| "green")?;
            r.attach_commit(a, red).map_err(|_| "a pixels")?;
            r.attach_commit(b, green).map_err(|_| "b pixels")?;
            r.attach_commit(child, blue).map_err(|_| "child pixels")?;
            r.attach_commit(root, blue).map_err(|_| "root pixels")?;
            kassert_eq!(r.pixel(root, 0, 0), Some(0xff00));
            let added = if add_child {
                let g = r.plain_surface().map_err(|_| "new grandchild")?;
                r.sub(manager, g, child).map_err(|_| "g role")?;
                r.attach_commit(g, red).map_err(|_| "g cache")?;
                Some(g)
            } else {
                r.request(b_role, 3, &[a])?;
                None
            };
            r.clear();
            r.request(root, 6, &[])?;
            kassert_eq!(r.pixel(root, 0, 0), Some(0xff00));
            if let Some(g) = added {
                kassert!(matches!(&r.client.states[&g], State::Surface(s) if s.copy.is_none()));
                kassert!(!r.events().contains(&(red, 0)));
            }
            r.request(child, 6, &[])?;
            r.request(root, 6, &[])?;
            kassert_eq!(r.pixel(root, 0, 0), Some(0xff0000));
        }
        Ok(())
    }
);

crate::ktest!(
    fn wayland_repeated_desync_does_not_flush_grandchildren() {
        // Mutant: remove the was_sync guard in set_desync.
        let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
        let manager = r.bind_w4(6).map_err(|_| "manager")?;
        let (root, _, _) = r.surface().map_err(|_| "root")?;
        let child = r.plain_surface().map_err(|_| "child")?;
        let role = r.sub(manager, child, root).map_err(|_| "sub")?;
        let grand = r.plain_surface().map_err(|_| "grand")?;
        r.sub(manager, grand, child).map_err(|_| "grand role")?;
        let (blue, _) = r.solid(0xff, false).map_err(|_| "blue")?;
        let (red, _) = r.solid(0xff0000, false).map_err(|_| "red")?;
        r.attach_commit(child, blue).map_err(|_| "child pixels")?;
        r.attach_commit(root, blue).map_err(|_| "root pixels")?;
        r.request(role, 5, &[])?;
        r.attach_commit(grand, red).map_err(|_| "grand cache")?;
        r.clear();
        r.request(role, 5, &[])?;
        kassert_eq!(r.pixel(root, 0, 0), Some(0xff));
        kassert!(!r.events().contains(&(red, 0)));
        r.request(child, 6, &[])?;
        kassert_eq!(r.pixel(root, 0, 0), Some(0xff0000));
        Ok(())
    }
);

crate::ktest!(
    fn wayland_destroyed_subsurface_commits_release_and_answer_callbacks() {
        // Mutants: omit roleless release, ready_callbacks append, or damage clear.
        let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
        let manager = r.bind_w4(6).map_err(|_| "manager")?;
        let root = r.plain_surface().map_err(|_| "root")?;
        let child = r.plain_surface().map_err(|_| "child")?;
        let role = r.sub(manager, child, root).map_err(|_| "role")?;
        let (blue, _) = r.solid(0xff, false).map_err(|_| "blue")?;
        let cached = r.id();
        r.request(child, 3, &[cached])?;
        r.attach_commit(child, blue).map_err(|_| "cache")?;
        r.clear();
        r.request(role, 0, &[])?;
        kassert!(r.events().contains(&(blue, 0)));
        kassert!(r.events().contains(&(cached, 0)));
        let cb = r.id();
        r.request(child, 3, &[cb])?;
        r.request(child, 2, &[0, 0, 4, 4])?;
        r.clear();
        r.attach_commit(child, blue).map_err(|_| "roleless commit")?;
        kassert!(r.events().contains(&(blue, 0)));
        kassert!(r.events().contains(&(cb, 0)));
        kassert!(matches!(&r.client.states[&child], State::Surface(s)
            if s.damage.rectangles().is_empty() && s.buffer_damage.rectangles().is_empty()));
        Ok(())
    }
);

crate::ktest!(
    fn wayland_bufferless_child_destroy_refunds_root_copy() {
        // Mutants: omit copy drop on unchanged layers or leave pending == [0] unmapped.
        for unmap in [false, true] {
            let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
            let manager = r.bind_w4(6).map_err(|_| "manager")?;
            let (root, xdg, _) = r.surface().map_err(|_| "root")?;
            let (blue, _) = r.solid(0xff, false).map_err(|_| "blue")?;
            r.attach_commit(root, blue).map_err(|_| "root pixels")?;
            let baseline = r.client.counters.memory.load(Ordering::Acquire);
            let child = r.plain_surface().map_err(|_| "child")?;
            r.sub(manager, child, root).map_err(|_| "sub")?;
            r.request(root, 6, &[])?;
            kassert_eq!(r.client.counters.memory.load(Ordering::Acquire), baseline + 64);
            if unmap {
                r.request(root, 1, &[0, 0, 0])?;
                r.request(root, 6, &[])?;
            }
            r.request(child, 0, &[])?;
            kassert!(matches!(&r.client.states[&root], State::Surface(s)
                if s.copy.is_none() && s.tree.pending.is_empty()));
            if unmap {
                r.request(root, 6, &[])?;
                let serial = r.client.configures.back().ok_or("remap configure")?.0;
                r.request(xdg, 4, &[serial])?;
                r.attach_commit(root, blue).map_err(|_| "remap")?;
            }
            kassert_eq!(r.client.counters.memory.load(Ordering::Acquire), baseline);
            kassert!(matches!(&r.client.states[&root], State::Surface(s) if s.copy.is_none()));
        }
        Ok(())
    }
);

crate::ktest!(
    fn wayland_drag_cancel_requires_source_v3() {
        // Mutant: send cancelled for start_drag without checking source.version >= 3.
        for version in 1u32..=3 {
            let mut r = Rig::new(Hub::new(Desktop::without_screen()), 1)?;
            let manager = r.id();
            let mut body = 7u32.to_le_bytes().to_vec();
            body.extend(wire_string("wl_data_device_manager"));
            body.extend(version.to_le_bytes());
            body.extend(manager.to_le_bytes());
            r.raw(2, 0, body, vec![]).map_err(|_| "manager")?;
            let seat = r.bind_seat(5).map_err(|_| "seat")?;
            let source = r.id();
            r.request(manager, 0, &[source])?;
            let device = r.id();
            r.request(manager, 1, &[device, seat])?;
            let origin = r.plain_surface().map_err(|_| "origin")?;
            r.clear();
            r.request(device, 0, &[source, origin, 0, 1])?;
            kassert_eq!(r.events(), if version >= 3 { vec![(source, 2)] } else { vec![] });
        }
        Ok(())
    }
);
