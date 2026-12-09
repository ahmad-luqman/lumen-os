//! Bounded subsurface trees, synchronized buffer caches and premultiplied composition.
use super::*;

#[derive(Default)]
pub(super) struct Tree {
    // Zero denotes the parent's own layer, between its below/above children.
    pub(super) pending: Vec<u32>,
    active: Vec<u32>,
}
pub(super) struct Subsurface {
    parent: u32,
    sync: bool,
    position: (i32, i32),
    pending_position: (i32, i32),
    cache: Option<Cached>,
}
struct Cached {
    attach: Option<Option<Attached>>,
    scale: i32,
    transform: t::WlOutputTransform,
    damage: Region,
    buffer_damage: Region,
    callbacks: Vec<u32>,
}
/// A separately charged surface copy. Dropping it refunds memory even on errors.
pub(super) struct Copy {
    pub(super) pixels: lumen_gfx::Surface,
    key: Option<CopyKey>,
    counters: Arc<Counters>,
}
impl Drop for Copy {
    fn drop(&mut self) {
        self.counters.memory.fetch_sub(self.pixels.pixels().len() * 4, Ordering::AcqRel);
    }
}
impl Client {
    fn surface_ref(&self, sid: u32) -> Result<&Surface> {
        match self.states.get(&sid) {
            Some(State::Surface(s)) => Ok(s),
            _ => Err(WireError::InvalidObject(sid).into()),
        }
    }
    fn synchronized(&self, s: &Surface) -> bool {
        let mut sub = s.sub.as_ref();
        while let Some(link) = sub {
            if link.sync {
                return true;
            }
            sub = self.surface_ref(link.parent).ok().and_then(|p| p.sub.as_ref());
        }
        false
    }
    pub(super) fn subsurface_request(&mut self, m: &Message<Rc<Received>>) -> Result<()> {
        let id = m.object.id;
        if m.object.interface.name == "wl_subcompositor" {
            if m.spec.name == "destroy" {
                return self.delete(id);
            }
            let sid = m.object(1)?.ok_or(WireError::InvalidObject(0))?;
            let parent = m.object(2)?.ok_or(WireError::InvalidObject(0))?;
            let edges: Vec<_> = self
                .states
                .iter()
                .filter_map(|(&sid, state)| match state {
                    State::Surface(s) => s.sub.as_ref().map(|sub| (sid, sub.parent)),
                    _ => None,
                })
                .collect();
            use lumen_wayland::composition::{TreeError, check_link};
            let checked = check_link(&edges, sid, parent);
            if checked == Err(TreeError::Cycle) {
                // ARCHITECTURE's cycle row fixes code 0 (the pinned XML calls bad_parent 1).
                return Err(error("wl_subcompositor", id, 0, "subsurface parent would create a cycle"));
            }
            let s = self.surface_ref(sid)?;
            if s.xdg.is_some()
                || s.cursor
                || s.sub.is_some()
                || self.states.values().any(|state| matches!(state, State::Subsurface(child) if *child == sid))
            {
                return Err(error("wl_subcompositor", id, 0, "surface already has a role"));
            }
            match checked {
                Err(TreeError::Count) => return Err(memory("too many subsurfaces")),
                Err(TreeError::Depth) => return Err(memory("subsurface tree exceeds depth 4")),
                _ => {}
            }
            self.with_surface(parent, |c, p| {
                if p.tree.pending.is_empty() {
                    p.tree.pending.push(0);
                }
                // Preserve released root content before the first child can overwrite it.
                if p.sub.is_none()
                    && p.copy.is_none()
                    && let Some(mapped) = p.mapped.as_mut()
                {
                    let pixels = mapped.handle.surface_mut();
                    let (w, h) = (pixels.width(), pixels.height());
                    let mut copy = c.new_copy(w, h)?;
                    copy.pixels.blit(pixels, pixels.bounds(), 0, 0);
                    for pixel in copy.pixels.pixels_mut() {
                        *pixel |= 0xff00_0000;
                    }
                    copy.key = mapped.copy_key;
                    p.copy = Some(copy);
                }
                p.tree.pending.push(sid);
                Ok(())
            })?;
            self.with_surface(sid, |_, s| {
                s.sub_role = true;
                s.sub =
                    Some(Subsurface { parent, sync: true, position: (0, 0), pending_position: (0, 0), cache: None });
                Ok(())
            })?;
            return self.child(m.new_id(0)?, &t::WL_SUBSURFACE, id, State::Subsurface(sid));
        }
        let Some(State::Subsurface(sid)) = self.states.get(&id) else {
            return Err(WireError::InvalidObject(id).into());
        };
        let sid = *sid;
        // Destroying the wl_surface makes its role object inert except for destroy.
        if self.surface_ref(sid).is_err() {
            return if m.spec.name == "destroy" { self.delete(id) } else { Ok(()) };
        }
        let parent = self.surface_ref(sid)?.sub.as_ref().map(|s| s.parent);
        match m.spec.name {
            "destroy" => {
                self.detach_subsurface(sid)?;
                self.delete(id)?;
            }
            "set_position" => self.with_surface(sid, |_, s| {
                if let Some(sub) = &mut s.sub {
                    sub.pending_position = (m.int(0)?, m.int(1)?);
                }
                Ok(())
            })?,
            "place_above" | "place_below" => {
                let other = m.object(0)?.ok_or(WireError::InvalidObject(0))?;
                let Some(parent) = parent else { return Ok(()) };
                let sibling = self.surface_ref(other)?.sub.as_ref().is_some_and(|sub| sub.parent == parent);
                if other == sid || (other != parent && !sibling) {
                    return Err(error("wl_subsurface", id, 0, "surface is not a sibling or parent"));
                }
                self.with_surface(parent, |_, p| {
                    p.tree.pending.retain(|&s| s != sid);
                    let target = if other == parent { 0 } else { other };
                    let at = p.tree.pending.iter().position(|&s| s == target).ok_or(WireError::InvalidObject(other))?;
                    p.tree.pending.insert(at + usize::from(m.spec.name == "place_above"), sid);
                    Ok(())
                })?;
            }
            "set_sync" | "set_desync" => {
                self.with_surface(sid, |c, s| {
                    if let Some(sub) = &mut s.sub {
                        sub.sync = m.spec.name == "set_sync";
                    }
                    if !c.synchronized(s) && s.sub.as_ref().is_some_and(|sub| sub.cache.is_some()) {
                        c.apply_cached(sid, s)?;
                        c.apply_children(s, true)?;
                        c.tree_changed = true;
                    }
                    Ok(())
                })?;
            }
            _ => return Err(WireError::InvalidMethod { object: m.object, opcode: m.opcode }.into()),
        }
        Ok(())
    }
    pub(super) fn destroy_surface_tree(&mut self, sid: u32, s: &mut Surface) -> Result<()> {
        if let Some(sub) = s.sub.take() {
            if self.surface_ref(sub.parent).is_ok() {
                self.with_surface(sub.parent, |_, parent| {
                    parent.tree.pending.retain(|&id| id != sid);
                    parent.tree.active.retain(|&id| id != sid);
                    Ok(())
                })?;
            }
            if let Some(cache) = sub.cache {
                if let Some(Some(a)) = cache.attach {
                    self.release_buffer(&a)?;
                }
                s.callbacks.extend(cache.callbacks);
            }
        }
        let children: Vec<_> = s.tree.pending.iter().copied().filter(|&id| id != 0).collect();
        for child in children {
            self.detach_subsurface(child)?;
        }
        self.tree_changed = true;
        Ok(())
    }
    fn detach_subsurface(&mut self, sid: u32) -> Result<()> {
        let parent = self.surface_ref(sid)?.sub.as_ref().map(|s| s.parent);
        if let Some(parent) = parent
            && self.surface_ref(parent).is_ok()
        {
            self.with_surface(parent, |_, p| {
                p.tree.pending.retain(|&s| s != sid);
                p.tree.active.retain(|&s| s != sid);
                Ok(())
            })?;
        }
        self.with_surface(sid, |c, s| {
            if let Some(mut sub) = s.sub.take()
                && let Some(cache) = sub.cache.take()
            {
                if let Some(Some(a)) = cache.attach {
                    c.release_buffer(&a)?;
                }
                s.callbacks.extend(cache.callbacks);
            }
            s.copy = None;
            s.current = None;
            c.tree_changed = true;
            Ok(())
        })
    }
    fn cache_commit(&mut self, s: &mut Surface) -> Result<()> {
        let mut next = Cached {
            attach: s.pending_attach.take(),
            scale: s.scale,
            transform: s.transform,
            damage: core::mem::replace(&mut s.damage, Region::new((i32::MAX, i32::MAX))),
            buffer_damage: core::mem::replace(&mut s.buffer_damage, Region::new((i32::MAX, i32::MAX))),
            callbacks: core::mem::take(&mut s.callbacks),
        };
        if let Some(old) = s.sub.as_mut().and_then(|sub| sub.cache.take()) {
            if next.attach.is_none() {
                next.attach = old.attach;
            } else if let Some(Some(a)) = old.attach
                && !next.attach.as_ref().and_then(Option::as_ref).is_some_and(|n| Rc::ptr_eq(&a.buffer, &n.buffer))
            {
                self.release_buffer(&a)?;
            }
            for r in old.damage.rectangles() {
                next.damage.add(*r);
            }
            for r in old.buffer_damage.rectangles() {
                next.buffer_damage.add(*r);
            }
            next.callbacks.splice(0..0, old.callbacks);
        }
        if let Some(sub) = &mut s.sub {
            sub.cache = Some(next);
        }
        Ok(())
    }
    fn apply_cached(&mut self, sid: u32, s: &mut Surface) -> Result<()> {
        let Some(mut cache) = s.sub.as_mut().and_then(|sub| sub.cache.take()) else { return Ok(()) };
        // A parent's commit must not consume the child's uncommitted requests.
        core::mem::swap(&mut cache.attach, &mut s.pending_attach);
        core::mem::swap(&mut cache.scale, &mut s.scale);
        core::mem::swap(&mut cache.transform, &mut s.transform);
        core::mem::swap(&mut cache.damage, &mut s.damage);
        core::mem::swap(&mut cache.buffer_damage, &mut s.buffer_damage);
        core::mem::swap(&mut cache.callbacks, &mut s.callbacks);
        let result = self.commit_subsurface(sid, s);
        core::mem::swap(&mut cache.attach, &mut s.pending_attach);
        core::mem::swap(&mut cache.scale, &mut s.scale);
        core::mem::swap(&mut cache.transform, &mut s.transform);
        core::mem::swap(&mut cache.damage, &mut s.damage);
        core::mem::swap(&mut cache.buffer_damage, &mut s.buffer_damage);
        // Applied callbacks await the root's present; uncommitted ones stay pending.
        s.ready_callbacks.append(&mut s.callbacks);
        s.callbacks = cache.callbacks;
        result
    }
    fn apply_children(&mut self, parent: &mut Surface, inherited: bool) -> Result<()> {
        parent.tree.active.clone_from(&parent.tree.pending);
        let mut todo: Vec<_> =
            parent.tree.pending.iter().copied().filter(|&id| id != 0).map(|id| (id, inherited)).collect();
        while let Some((sid, inherited)) = todo.pop() {
            self.with_surface(sid, |c, s| {
                let Some(sub) = &mut s.sub else { return Ok(()) };
                sub.position = sub.pending_position;
                let sync = inherited || sub.sync;
                if sync {
                    c.apply_cached(sid, s)?;
                    s.tree.active.clone_from(&s.tree.pending);
                    todo.extend(s.tree.pending.iter().copied().filter(|&id| id != 0).map(|id| (id, true)));
                }
                Ok(())
            })?;
        }
        Ok(())
    }
    fn new_copy(&self, w: u32, h: u32) -> Result<Copy> {
        let bytes = (w as usize)
            .checked_mul(h as usize)
            .and_then(|n| n.checked_mul(4))
            .ok_or_else(|| memory("surface size overflow"))?;
        self.hub.charge(self.uid, &self.counters, Some(0), bytes).map_err(memory)?;
        let Some(pixels) = lumen_gfx::Surface::with_stride(w, h, w as usize) else {
            self.counters.memory.fetch_sub(bytes, Ordering::AcqRel);
            return Err(memory("surface copy allocation"));
        };
        Ok(Copy { pixels, key: None, counters: self.counters.clone() })
    }
    pub(super) fn ensure_copy(&self, s: &mut Surface, w: u32, h: u32) -> Result<()> {
        if s.copy.as_ref().is_none_or(|c| (c.pixels.width(), c.pixels.height()) != (w, h)) {
            let mut copy = self.new_copy(w, h)?;
            if let Some(old) = &s.copy {
                copy.pixels.blit(&old.pixels, old.pixels.bounds(), 0, 0);
            }
            s.copy = Some(copy);
        }
        Ok(())
    }
    fn commit_subsurface(&mut self, sid: u32, s: &mut Surface) -> Result<()> {
        let attaching = s.pending_attach.is_some();
        if let Some(next) = s.pending_attach.take() {
            s.current = next;
        }
        if let Some(a) = s.current.clone() {
            let size = (a.buffer.layout.width() as i32, a.buffer.layout.height() as i32);
            transform::check_size(s.scale, size).map_err(|e| e.protocol_error(sid))?;
            let full = transform::to_surface(Rect::new(0, 0, size.0, size.1), s.transform, s.scale, size)
                .map_err(|e| e.protocol_error(sid))?;
            let (sw, sh) = self.hub.desktop.screen_size().ok_or_else(|| memory("no desktop"))?;
            // Bound stored copies independently of potentially hostile positions.
            let geometry = full.clip((sw as i32, sh as i32));
            self.ensure_copy(s, geometry.width as u32, geometry.height as u32)?;
            let copy = s.copy.as_mut().unwrap();
            let key = CopyKey { geometry, scale: s.scale, transform: s.transform, buffer_size: size };
            let mut damage = Region::new((geometry.width, geometry.height));
            if copy.key != Some(key) {
                damage.add(geometry);
            } else {
                for r in s.damage.rectangles() {
                    damage.add(*r);
                }
                for r in s.buffer_damage.rectangles() {
                    damage
                        .add(transform::to_surface(*r, s.transform, s.scale, size).map_err(|e| e.protocol_error(sid))?);
                }
            }
            bound_damage(&mut damage, geometry.width as u32, geometry.height as u32);
            if attaching {
                let live = matches!(self.states.get(&a.id), Some(State::Buffer(b)) if Rc::ptr_eq(b, &a.buffer));
                copy_pixels_inner(
                    true,
                    &a,
                    geometry,
                    s.scale,
                    s.transform,
                    damage.rectangles(),
                    &mut copy.pixels,
                    &self.hub.stop,
                )
                .map_err(|e| buffer_copy_fault(e, live))?;
                copy.key = Some(key);
                self.release_buffer(&a)?;
            }
        } else {
            s.copy = None;
        }
        s.damage.clear();
        s.buffer_damage.clear();
        self.tree_changed = true;
        Ok(())
    }
    pub(super) fn commit_tree(&mut self, sid: u32, s: &mut Surface) -> Result<()> {
        if s.sub.is_some() {
            self.cache_commit(s)?;
            if self.synchronized(s) {
                return Ok(());
            }
            self.apply_cached(sid, s)?;
        } else if s.xdg.is_none() && !s.cursor && s.sub_role {
            // A destroyed role object leaves a permanently typed but unmapped surface.
            if let Some(Some(a)) = s.pending_attach.take() {
                self.release_buffer(&a)?;
            }
        } else {
            self.commit(sid, s)?;
        }
        self.apply_children(s, false)?;
        if !s.tree.pending.is_empty() || s.sub.is_some() || s.copy.is_some() {
            self.tree_changed = true;
        }
        Ok(())
    }
    pub(super) fn refresh_trees(&mut self) -> Result<()> {
        if !core::mem::take(&mut self.tree_changed) {
            return Ok(());
        }
        let roots: Vec<_> = self
            .states
            .iter()
            .filter_map(|(&id, s)| match s {
                State::Surface(s) if s.sub.is_none() && s.copy.is_some() && s.mapped.is_some() => Some(id),
                _ => None,
            })
            .collect();
        for root in roots {
            // Emit a bounded, iterative painter's-order traversal, including parent layers.
            let mut layers = Vec::with_capacity(17);
            let mut todo = vec![(root, 0i64, 0i64, false)];
            while let Some((sid, x, y, layer)) = todo.pop() {
                let s = self.surface_ref(sid)?;
                if s.current.is_none() {
                    continue;
                }
                if layer || s.tree.active.is_empty() {
                    layers.push((sid, x, y));
                    continue;
                }
                for &child in s.tree.active.iter().rev() {
                    if child == 0 {
                        todo.push((sid, x, y, true));
                    } else if let Some(sub) = self.surface_ref(child)?.sub.as_ref() {
                        todo.push((child, x + i64::from(sub.position.0), y + i64::from(sub.position.1), false));
                    }
                }
            }
            self.with_surface(root, |c, s| {
                let Some(mapped) = s.mapped.as_mut() else { return Ok(()) };
                let target = mapped.handle.surface_mut();
                target.fill(0);
                let origin = mapped.geometry_origin;
                for &(sid, x, y) in &layers {
                    let source = if sid == root { s.copy.as_ref() } else { c.surface_ref(sid)?.copy.as_ref() };
                    if let Some(source) = source {
                        // Root copies already have window geometry applied.
                        let (x, y) =
                            if sid == root { (0, 0) } else { (x - i64::from(origin.0), y - i64::from(origin.1)) };
                        blend_copy(&source.pixels, target, x, y);
                    }
                }
                let bounds = target.bounds();
                let sequence = mapped.handle.commit(&[bounds]);
                for (_, seq) in &mut s.waiting {
                    *seq = sequence;
                }
                let wid = mapped.handle.id();
                let mut wants = !s.waiting.is_empty();
                for &(sid, _, _) in &layers {
                    if sid != root {
                        c.with_surface(sid, |_, child| {
                            wants |= !child.ready_callbacks.is_empty();
                            child
                                .cursor_waiting
                                .extend(child.ready_callbacks.drain(..).map(|cb| (cb, root, wid, sequence)));
                            Ok(())
                        })?;
                    }
                }
                if wants {
                    mapped.handle.request_present();
                }
                Ok(())
            })?;
        }
        Ok(())
    }
}
fn blend_copy(source: &lumen_gfx::Surface, target: &mut lumen_gfx::Surface, x: i64, y: i64) {
    let left = x.max(0);
    let top = y.max(0);
    let right = (x + i64::from(source.width())).min(i64::from(target.width()));
    let bottom = (y + i64::from(source.height())).min(i64::from(target.height()));
    for dy in top..bottom {
        for dx in left..right {
            let src = source.row((dy - y) as u32)[(dx - x) as usize];
            let dst = target.row_mut(dy as u32);
            let old = dst[dx as usize];
            dst[dx as usize] = lumen_wayland::composition::over(src, old);
        }
    }
}
