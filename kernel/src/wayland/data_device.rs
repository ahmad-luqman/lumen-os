//! Bounded clipboard stub: accepts sources and devices, never offers data.
use super::*;

impl Client {
    pub(super) fn data_device_request(&mut self, m: &Message<Rc<Received>>) -> Result<()> {
        let id = m.object.id;
        match (m.object.interface.name, m.spec.name) {
            ("wl_data_device_manager", "create_data_source") => {
                self.child(m.new_id(0)?, &t::WL_DATA_SOURCE, id, State::Other)
            }
            ("wl_data_device_manager", "get_data_device") => {
                self.child(m.new_id(0)?, &t::WL_DATA_DEVICE, id, State::Other)
            }
            ("wl_data_source", "offer" | "set_actions") | ("wl_data_device", "set_selection" | "start_drag") => Ok(()),
            ("wl_data_source", "destroy") | ("wl_data_device", "release") => self.delete(id),
            _ => Err(WireError::InvalidMethod { object: m.object, opcode: m.opcode }.into()),
        }
    }
}
