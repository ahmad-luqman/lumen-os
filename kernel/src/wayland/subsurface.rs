//! Bounded subsurface trees, synchronized buffer caches and premultiplied composition.
use super::*;

#[derive(Default)]
pub(super) struct Tree {
    // Zero denotes the parent's own layer, between its below/above children.
    pub(super) pending: Vec<u32>,
    active: Vec<u32>,
    pub(super) revision: u64,
    composed: Vec<Layer>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
struct Layer {
    sid: u32,
    node: lumen_ui::NodeId,
    x: i64,
    y: i64,
    width: u32,
    height: u32,
    revision: u64,
}
pub(super) struct Subsurface {
    role: u32,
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
    bytes: usize,
}
impl Drop for Copy {
    fn drop(&mut self) {
        self.counters.memory.fetch_sub(self.bytes, Ordering::AcqRel);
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
                // The protocol XML assigns cycles bad_parent, including self-parenting.
                return Err(error(
                    "wl_subcompositor",
                    id,
                    t::WlSubcompositorError::BadParent as u32,
                    "subsurface parent would create a cycle",
                ));
            }
            let s = self.surface_ref(sid)?;
            if s.xdg.is_some() || s.cursor || s.sub.is_some() {
                return Err(error(
                    "wl_subcompositor",
                    id,
                    t::WlSubcompositorError::BadSurface as u32,
                    "surface already has a role",
                ));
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
                    p.copy = Some(copy);
                }
                p.tree.pending.push(sid);
                Ok(())
            })?;
            self.with_surface(sid, |_, s| {
                s.sub_role = true;
                s.sub = Some(Subsurface {
                    role: m.new_id(0)?,
                    parent,
                    sync: true,
                    position: (0, 0),
                    pending_position: (0, 0),
                    cache: None,
                });
                Ok(())
            })?;
            return self.child(m.new_id(0)?, &t::WL_SUBSURFACE, id, State::Subsurface(sid));
        }
        if matches!(self.states.get(&id), Some(State::Other)) {
            return if m.spec.name == "destroy" { self.delete(id) } else { Ok(()) };
        }
        let Some(State::Subsurface(sid)) = self.states.get(&id) else {
            return Err(WireError::InvalidObject(id).into());
        };
        let sid = *sid;
        let parent = self.surface_ref(sid)?.sub.as_ref().expect("live subsurface role").parent;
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
                let sibling = self.surface_ref(other)?.sub.as_ref().is_some_and(|sub| sub.parent == parent);
                if other == sid || (other != parent && !sibling) {
                    return Err(error(
                        "wl_subsurface",
                        id,
                        t::WlSubsurfaceError::BadSurface as u32,
                        "surface is not a sibling or parent",
                    ));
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
                    let sub = s.sub.as_mut().expect("live subsurface role");
                    let was_sync = sub.sync;
                    sub.sync = m.spec.name == "set_sync";
                    if was_sync && !c.synchronized(s) {
                        let committed = c.apply_cached(sid, s)?;
                        c.apply_children(s, true, committed)?;
                    }
                    Ok(())
                })?;
            }
            _ => return Err(WireError::InvalidMethod { object: m.object, opcode: m.opcode }.into()),
        }
        Ok(())
    }
    fn unlink(&mut self, parent: u32, sid: u32) -> Result<()> {
        if self.surface_ref(parent).is_ok() {
            self.with_surface(parent, |_, p| {
                p.tree.pending.retain(|&id| id != sid);
                p.tree.active.retain(|&id| id != sid);
                Ok(())
            })?;
        }
        Ok(())
    }
    fn drop_cache(&mut self, cache: Option<Cached>, s: &mut Surface) -> Result<()> {
        if let Some(cache) = cache {
            if let Some(Some(a)) = cache.attach {
                self.release_buffer(&a)?;
            }
            s.ready_callbacks.extend(cache.callbacks);
        }
        Ok(())
    }
    pub(super) fn destroy_surface_tree(&mut self, sid: u32, s: &mut Surface) -> Result<()> {
        if let Some(sub) = s.sub.take() {
            self.states.insert(sub.role, State::Other);
            self.unlink(sub.parent, sid)?;
            self.drop_cache(sub.cache, s)?;
        }
        let children: Vec<_> = s.tree.pending.iter().copied().filter(|&id| id != 0).collect();
        for child in children {
            self.detach_subsurface(child)?;
        }
        Ok(())
    }
    fn detach_subsurface(&mut self, sid: u32) -> Result<()> {
        self.with_surface(sid, |c, s| {
            if let Some(sub) = s.sub.take() {
                c.states.insert(sub.role, State::Other);
                c.unlink(sub.parent, sid)?;
                c.drop_cache(sub.cache, s)?;
            }
            s.copy = None;
            s.current = None;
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
    fn apply_cached(&mut self, sid: u32, s: &mut Surface) -> Result<bool> {
        let Some(mut cache) = s.sub.as_mut().and_then(|sub| sub.cache.take()) else { return Ok(false) };
        // A parent's commit must not consume the child's uncommitted requests.
        swap_pending(&mut cache, s);
        core::mem::swap(&mut cache.callbacks, &mut s.callbacks);
        let result = self.commit_subsurface(sid, s);
        swap_pending(&mut cache, s);
        // Applied callbacks await the root's present; uncommitted ones stay pending.
        s.ready_callbacks.append(&mut s.callbacks);
        s.callbacks = cache.callbacks;
        result.map(|()| true)
    }
    fn apply_children(&mut self, parent: &mut Surface, inherited: bool, committed: bool) -> Result<()> {
        if committed {
            parent.tree.active.clone_from(&parent.tree.pending);
        }
        let mut todo: Vec<_> =
            parent.tree.active.iter().copied().filter(|&id| id != 0).map(|id| (id, inherited, committed)).collect();
        while let Some((sid, inherited, committed)) = todo.pop() {
            self.with_surface(sid, |c, s| {
                let Some(sub) = &mut s.sub else { return Ok(()) };
                if committed {
                    sub.position = sub.pending_position;
                }
                let sync = inherited || sub.sync;
                if sync {
                    let applied = c.apply_cached(sid, s)?;
                    if applied {
                        s.tree.active.clone_from(&s.tree.pending);
                    }
                    todo.extend(s.tree.active.iter().copied().filter(|&id| id != 0).map(|id| (id, true, applied)));
                }
                Ok(())
            })?;
        }
        Ok(())
    }
    fn new_copy(&self, w: u32, h: u32) -> Result<Copy> {
        self.charge_copy(w, h, None)
    }
    fn charge_copy(&self, w: u32, h: u32, old: Option<&mut Copy>) -> Result<Copy> {
        let bytes = (w as usize)
            .checked_mul(h as usize)
            .and_then(|n| n.checked_mul(4))
            .ok_or_else(|| memory("surface size overflow"))?;
        let old_bytes = old.as_ref().map_or(0, |c| c.bytes);
        let reserved = bytes.max(old_bytes);
        self.hub.charge(self.uid, &self.counters, Some(old_bytes), reserved).map_err(memory)?;
        let Some(mut pixels) = lumen_gfx::Surface::with_stride(w, h, w as usize) else {
            self.counters.memory.fetch_sub(reserved - old_bytes, Ordering::AcqRel);
            return Err(memory("surface copy allocation"));
        };
        if let Some(old) = old {
            pixels.blit(&old.pixels, old.pixels.bounds(), 0, 0);
            old.bytes = 0; // Its charge was transferred to the replacement.
        }
        self.counters.memory.fetch_sub(reserved - bytes, Ordering::AcqRel);
        Ok(Copy { pixels, key: None, counters: self.counters.clone(), bytes })
    }
    pub(super) fn ensure_copy<'a>(&self, s: &'a mut Surface, w: u32, h: u32) -> Result<&'a mut Copy> {
        if s.copy.as_ref().is_none_or(|c| (c.pixels.width(), c.pixels.height()) != (w, h)) {
            s.copy = Some(self.charge_copy(w, h, s.copy.as_mut())?);
        }
        s.copy.as_mut().ok_or_else(|| memory("surface copy missing"))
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
            let previous = self.ensure_copy(s, geometry.width as u32, geometry.height as u32)?.key;
            let key = CopyKey { geometry, scale: s.scale, transform: s.transform, buffer_size: size };
            let damage = damage_for(sid, s, previous, key)?;
            let scale = s.scale;
            let transform = s.transform;
            if attaching {
                let live = matches!(self.states.get(&a.id), Some(State::Buffer(b)) if Rc::ptr_eq(b, &a.buffer));
                let copy = s.copy.as_mut().expect("copy ensured above");
                copy_pixels(
                    true,
                    &a,
                    geometry,
                    scale,
                    transform,
                    damage.rectangles(),
                    &mut copy.pixels,
                    &self.hub.stop,
                )
                .map_err(|e| buffer_copy_fault(e, live))?;
                copy.key = Some(key);
                if !damage.rectangles().is_empty() {
                    s.tree.revision = s.tree.revision.wrapping_add(1);
                }
                self.release_buffer(&a)?;
            }
        } else {
            s.copy = None;
        }
        s.damage.clear();
        s.buffer_damage.clear();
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
            s.ready_callbacks.append(&mut s.callbacks);
            s.damage.clear();
            s.buffer_damage.clear();
        } else {
            self.commit(sid, s)?;
        }
        self.apply_children(s, false, true)?;
        Ok(())
    }
    pub(super) fn refresh_trees(&mut self) -> Result<()> {
        let roots: Vec<_> = self
            .states
            .iter()
            .filter_map(|(&id, state)| match state {
                State::Surface(s) if s.sub.is_none() => Some(id),
                _ => None,
            })
            .collect();
        for root in roots {
            let mapped = self.surface_ref(root)?.mapped.is_some();
            if !mapped {
                // Even windowless/unmapped trees must not strand a child's frame clock.
                let mut todo = vec![root];
                while let Some(sid) = todo.pop() {
                    self.with_surface(sid, |c, s| {
                        todo.extend(s.tree.pending.iter().copied().filter(|&id| id != 0));
                        drop_childless_copy(s);
                        for cb in s.ready_callbacks.drain(..) {
                            c.done(cb, crate::wayland::seat::now_ms())?;
                        }
                        Ok(())
                    })?;
                }
                continue;
            }
            if self.surface_ref(root)?.copy.is_none() {
                continue;
            }
            let origin = self.surface_ref(root)?.mapped.as_ref().map_or((0, 0), |m| m.geometry_origin);
            let mut layers = Vec::with_capacity(17);
            let mut members = Vec::with_capacity(17);
            let mut todo = vec![(root, 0i64, 0i64, false)];
            while let Some((sid, x, y, layer)) = todo.pop() {
                let s = self.surface_ref(sid)?;
                if !layer {
                    members.push(sid);
                }
                if s.current.is_none() {
                    continue;
                }
                if layer || s.tree.active.is_empty() {
                    if let Some(copy) = &s.copy {
                        let (x, y) =
                            if sid == root { (0, 0) } else { (x - i64::from(origin.0), y - i64::from(origin.1)) };
                        layers.push(Layer {
                            sid,
                            node: s.node,
                            x,
                            y,
                            width: copy.pixels.width(),
                            height: copy.pixels.height(),
                            revision: s.tree.revision,
                        });
                    }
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
                let mut damage = Region::new((target.width() as i32, target.height() as i32));
                let dirty = s.tree.composed != layers;
                if dirty {
                    // Changed layers include their old and new rectangles, so moves, removal,
                    // resize and restacking repaint the exposed pixels as well as new content.
                    for (previous, next) in [
                        (s.tree.composed.as_slice(), layers.as_slice()),
                        (layers.as_slice(), s.tree.composed.as_slice()),
                    ] {
                        for (i, layer) in previous.iter().enumerate() {
                            let at = next.iter().position(|other| other.node == layer.node);
                            let changed = at.is_none_or(|j| next[j] != *layer);
                            // Inserting/removing a layer does not dirty all the layers whose
                            // indices shift. Only inversions among surviving layers restack.
                            let restacked = layer.sid != root
                                && at.is_some_and(|j| {
                                    previous.iter().enumerate().any(|(k, other)| {
                                        next.iter()
                                            .position(|n| n.node == other.node)
                                            .is_some_and(|l| (k < i) != (l < j))
                                    })
                                });
                            if changed || restacked {
                                damage.add(layer_rect(*layer, target.width(), target.height()));
                            }
                        }
                    }
                }
                let wants = !s.ready_callbacks.is_empty()
                    || members
                        .iter()
                        .filter(|&&sid| sid != root)
                        .any(|&sid| c.surface_ref(sid).is_ok_and(|child| !child.ready_callbacks.is_empty()));
                if !dirty && !wants {
                    drop_childless_copy(s);
                    return Ok(());
                }
                for rect in damage.rectangles() {
                    for y in rect.y..rect.y + rect.height {
                        if c.hub.stop.load(Ordering::Acquire) {
                            return Err(Fault::Closed("stopped"));
                        }
                        target.row_mut(y as u32)[rect.x as usize..(rect.x + rect.width) as usize].fill(0);
                    }
                    for layer in &layers {
                        let source =
                            if layer.sid == root { s.copy.as_ref() } else { c.surface_ref(layer.sid)?.copy.as_ref() };
                        if let Some(source) = source {
                            blend_copy(&source.pixels, target, layer.x, layer.y, *rect, &c.hub.stop)?;
                        }
                    }
                }
                let rects: Vec<_> = damage
                    .rectangles()
                    .iter()
                    .map(|r| lumen_gfx::Rect::new(r.x, r.y, r.width as u32, r.height as u32))
                    .collect();
                let sequence = mapped.handle.commit(&rects);
                s.waiting.extend(s.ready_callbacks.drain(..).map(|cb| (cb, sequence)));
                let wid = mapped.handle.id();
                for &sid in &members {
                    if sid != root {
                        c.with_surface(sid, |_, child| {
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
                s.tree.composed = layers;
                drop_childless_copy(s);
                Ok(())
            })?;
        }
        Ok(())
    }
}
fn drop_childless_copy(s: &mut Surface) {
    if s.sub.is_none() && s.tree.pending.iter().all(|&id| id == 0) {
        s.copy = None;
        s.tree.pending.clear();
        s.tree.active.clear();
        s.tree.composed.clear();
    }
}
fn swap_pending(cache: &mut Cached, s: &mut Surface) {
    core::mem::swap(&mut cache.attach, &mut s.pending_attach);
    core::mem::swap(&mut cache.scale, &mut s.scale);
    core::mem::swap(&mut cache.transform, &mut s.transform);
    core::mem::swap(&mut cache.damage, &mut s.damage);
    core::mem::swap(&mut cache.buffer_damage, &mut s.buffer_damage);
}
fn layer_rect(layer: Layer, w: u32, h: u32) -> Rect {
    let left = layer.x.max(0).min(i64::from(w));
    let top = layer.y.max(0).min(i64::from(h));
    let right = (layer.x + i64::from(layer.width)).max(left).min(i64::from(w));
    let bottom = (layer.y + i64::from(layer.height)).max(top).min(i64::from(h));
    Rect::new(left as i32, top as i32, (right - left) as i32, (bottom - top) as i32)
}
fn blend_copy(
    source: &lumen_gfx::Surface,
    target: &mut lumen_gfx::Surface,
    x: i64,
    y: i64,
    damage: Rect,
    stop: &core::sync::atomic::AtomicBool,
) -> Result<()> {
    let left = x.max(i64::from(damage.x));
    let top = y.max(i64::from(damage.y));
    let right = (x + i64::from(source.width())).min(i64::from(damage.x) + i64::from(damage.width));
    let bottom = (y + i64::from(source.height())).min(i64::from(damage.y) + i64::from(damage.height));
    if right <= left || bottom <= top {
        return Ok(());
    }
    for dy in top..bottom {
        if stop.load(Ordering::Acquire) {
            return Err(Fault::Closed("stopped"));
        }
        let src = &source.row((dy - y) as u32)[(left - x) as usize..(right - x) as usize];
        let dst = &mut target.row_mut(dy as u32)[left as usize..right as usize];
        for (src, dst) in src.iter().zip(dst) {
            *dst = lumen_wayland::composition::over(*src, *dst);
        }
    }
    Ok(())
}
