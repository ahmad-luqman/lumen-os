//! Server-side decoration negotiation, ordered with the xdg configure sequence.
use super::*;

impl Client {
    pub(super) fn decoration_request(&mut self, m: &Message<Rc<Received>>) -> Result<()> {
        let id = m.object.id;
        match (m.object.interface.name, m.spec.name) {
            ("zxdg_decoration_manager_v1", "destroy") => self.delete(id),
            ("zxdg_decoration_manager_v1", "get_toplevel_decoration") => {
                let top = m.object(1)?.ok_or(WireError::InvalidObject(0))?;
                let Some(State::Top(sid)) = self.states.get(&top) else {
                    return Err(WireError::InvalidObject(top).into());
                };
                let sid = *sid;
                let decoration = m.new_id(0)?;
                self.child(decoration, &t::ZXDG_TOPLEVEL_DECORATION_V1, id, State::Decoration(sid))?;
                self.with_surface(sid, |c, s| {
                    if s.decoration.is_some() {
                        return Err(error(
                            "zxdg_toplevel_decoration_v1",
                            decoration,
                            t::ZxdgToplevelDecorationV1Error::AlreadyConstructed as u32,
                            "toplevel already has a decoration",
                        ));
                    }
                    if s.current.is_some() || s.pending_attach.as_ref().is_some_and(Option::is_some) {
                        return Err(error(
                            "zxdg_toplevel_decoration_v1",
                            decoration,
                            t::ZxdgToplevelDecorationV1Error::UnconfiguredBuffer as u32,
                            "toplevel already has a buffer",
                        ));
                    }
                    s.decoration = Some(decoration);
                    if s.configured {
                        c.configure(s)?;
                    }
                    Ok(())
                })
            }
            ("zxdg_toplevel_decoration_v1", _) => {
                let Some(State::Decoration(sid)) = self.states.get(&id) else {
                    return Err(WireError::InvalidObject(id).into());
                };
                self.with_surface(*sid, |c, s| {
                    match m.spec.name {
                        "destroy" => {
                            s.decoration = None;
                            c.delete(id)?;
                        }
                        "set_mode" | "unset_mode" => {
                            if m.spec.name == "set_mode"
                                && t::ZxdgToplevelDecorationV1Mode::from_u32(m.uint(0)?).is_none()
                            {
                                return Err(error(
                                    "zxdg_toplevel_decoration_v1",
                                    id,
                                    t::ZxdgToplevelDecorationV1Error::InvalidMode as u32,
                                    "invalid decoration mode",
                                ));
                            }
                            if s.configured {
                                c.configure(s)?;
                            }
                        }
                        _ => return Err(WireError::InvalidMethod { object: m.object, opcode: m.opcode }.into()),
                    }
                    Ok(())
                })
            }
            _ => Err(WireError::InvalidMethod { object: m.object, opcode: m.opcode }.into()),
        }
    }
}
