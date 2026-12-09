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
        kassert!(matches!(clients[0].map(),Err(Fault::Protocol(e)) if e.code==2));
        kassert!(matches!(clients[2].map(),Err(Fault::Protocol(e)) if e.code==2));
        kassert!(matches!(clients[5].map(),Err(Fault::Protocol(e)) if e.code==2));
        kassert_eq!(hub.clients.lock().iter().map(|s| s.counters.windows.load(Ordering::Acquire)).sum::<usize>(), 16);
        // Free another uid's four: uid 1 still cannot exceed eight.
        clients[4].client.states.clear();
        kassert!(matches!(clients[2].map(),Err(Fault::Protocol(e)) if e.code==2));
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
        let mut attached = Attached { id: 9, buffer, x: 0, y: 0 };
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
        )
        .map_err(|_| "geometry")?;
        kassert_eq!(
            [target.pixel(0, 0), target.pixel(1, 0), target.pixel(0, 1), target.pixel(1, 1)],
            [Some(6), Some(99), Some(99), Some(99)]
        );
        attached.x = i32::MIN;
        attached.y = i32::MAX;
        copy_pixels(
            &attached,
            Rect::new(0, 0, 2, 2),
            i32::MAX,
            t::WlOutputTransform::Value270,
            &[Rect::new(0, 0, 2, 2)],
            &mut target,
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
        let shown = format!("{}", LogText(&raw));
        kassert!(!shown.contains('\n') && !shown.contains('\u{202e}'));
        kassert!(shown.contains("\\u{a}") && shown.contains("\\u{202e}"));
        kassert!(shown.len() < 280);
        Ok(())
    }
);
