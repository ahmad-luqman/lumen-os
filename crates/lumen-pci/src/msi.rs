//! Single-message MSI programming, including firmware-enabled capabilities.
use crate::{ConfigSpace, PciAddr, cap, command, msix::Message, reg};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    NotMsi,
    Bounds,
    Readback,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::NotMsi => "capability is not MSI",
            Self::Bounds => "MSI capability exceeds configuration space bounds",
            Self::Readback => "MSI register write did not read back",
        })
    }
}

/// Program one edge-triggered fixed-delivery message. Mask-capable devices
/// remain masked; others can interrupt as soon as this function enables MSI.
/// The caller must install its handler and reserve its vector before calling.
pub fn program(cs: &mut impl ConfigSpace, addr: PciAddr, offset: u8, message: Message) -> Result<Option<u16>, Error> {
    let at = u16::from(offset);
    if at < 0x40 || !at.is_multiple_of(4) {
        return Err(Error::Bounds);
    }
    let header = cs.read(addr, at);
    if header as u8 != cap::id::MSI {
        return Err(Error::NotMsi);
    }
    let control = (header >> 16) as u16;
    let wide = control & (1 << 7) != 0;
    let masked = control & (1 << 8) != 0;
    let data = at + if wide { 12 } else { 8 };
    let mask = data + 4;
    if (if masked { mask + 8 } else { data + 4 }) > 256 {
        return Err(Error::Bounds);
    }
    let write_control = |cs: &mut _, value: u16| {
        ConfigSpace::write(cs, addr, at, (header & 0xffff) | (u32::from(value) << 16));
        ConfigSpace::read16(cs, addr, at + 2)
    };
    if write_control(cs, control & !1) & 1 != 0 {
        return Err(Error::Readback);
    }
    let single = control & !(1 | 0x70);
    if write_control(cs, single) & 0x71 != 0 {
        return Err(Error::Readback);
    }
    let cmd = cs.read16(addr, reg::COMMAND);
    cs.write_command(addr, cmd | command::INTX_DISABLE);
    if masked {
        let old = cs.read(addr, mask);
        cs.write(addr, mask, old | 1);
        if cs.read(addr, mask) & 1 == 0 {
            return Err(Error::Readback);
        }
    }
    cs.write(addr, at + 4, message.address as u32);
    if wide {
        cs.write(addr, at + 8, (message.address >> 32) as u32);
    }
    let old = cs.read(addr, data);
    cs.write(addr, data, (old & 0xffff0000) | (message.data & 0xffff));
    if write_control(cs, single | 1) & 0x71 != 1 {
        return Err(Error::Readback);
    }
    Ok(masked.then_some(mask))
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use std::vec::Vec;
    struct Cs {
        regs: [u32; 64],
        events: Vec<(bool, u16, u32)>,
        sticky: Option<(u16, u32, u32)>,
    }
    impl ConfigSpace for Cs {
        fn read(&mut self, _: PciAddr, at: u16) -> u32 {
            let v = self.regs[at as usize / 4];
            self.events.push((false, at, v));
            v
        }
        fn write(&mut self, _: PciAddr, at: u16, v: u32) {
            self.events.push((true, at, v));
            self.regs[at as usize / 4] = match self.sticky {
                Some((offset, mask, bits)) if offset == at => (v & !mask) | bits,
                _ => v,
            };
        }
    }
    fn check(wide: bool, masked: bool) {
        let mut cs = Cs { regs: [0; 64], events: Vec::new(), sticky: None };
        let ctl = 1 | 0x70 | if wide { 0x80 } else { 0 } | if masked { 0x100 } else { 0 };
        cs.regs[16] = (ctl << 16) | 5;
        cs.regs[1] = 0xffff0007;
        cs.regs[if wide { 19 } else { 18 }] = 0xabcd0000;
        cs.regs[if wide { 20 } else { 19 }] = 0x80000008;
        let addr = PciAddr::new(0, 0, 1, 0).unwrap();
        let mask = program(&mut cs, addr, 0x40, Message::fixed(3, 0x91)).unwrap();
        assert_eq!(mask, masked.then_some(if wide { 0x50 } else { 0x4c }));
        let writes: Vec<_> = cs.events.iter().filter(|e| e.0).map(|e| (e.1, e.2)).collect();
        assert_eq!(writes[0], (0x40, ((ctl & !1) << 16) | 5));
        assert_eq!(writes[1], (0x40, ((ctl & !0x71) << 16) | 5));
        assert_eq!(writes[2], (reg::COMMAND, 0x407));
        assert_eq!(writes.last(), Some(&(0x40, (((ctl & !0x71) | 1) << 16) | 5)));
        let mut expected =
            std::vec![(0x40, ((ctl & !1) << 16) | 5), (0x40, ((ctl & !0x71) << 16) | 5), (reg::COMMAND, 0x407)];
        if masked {
            expected.push((if wide { 0x50 } else { 0x4c }, 0x80000009));
        }
        expected.push((0x44, 0xfee03000));
        if wide {
            expected.push((0x48, 0));
        }
        expected.push((if wide { 0x4c } else { 0x48 }, 0xabcd0091));
        expected.push((0x40, (((ctl & !0x71) | 1) << 16) | 5));
        assert_eq!(writes, expected);
        assert_eq!(cs.regs[17], 0xfee03000);
        if wide {
            assert_eq!(cs.regs[18], 0);
        }
        assert_eq!(cs.regs[if wide { 19 } else { 18 }], 0xabcd0091);
        if let Some(mask) = mask {
            assert_eq!(cs.regs[mask as usize / 4] & 1, 1);
        }
        for (i, e) in cs.events.iter().enumerate().filter(|(_, e)| e.0 && e.1 == 0x40) {
            assert_eq!(cs.events[i + 1], (false, 0x40, e.2));
        }
    }
    #[test]
    fn msi_program_32_bit() {
        check(false, false);
    }
    #[test]
    fn msi_program_64_bit() {
        check(true, false);
    }
    #[test]
    fn msi_program_masked() {
        check(false, true);
        check(true, true);
    }
    #[test]
    fn msi_rejects_kind_and_bounds_before_writing() {
        let addr = PciAddr::new(0, 0, 1, 0).unwrap();
        for (offset, header, error) in [
            (0x40, 0, Error::NotMsi),
            (0x3c, 5, Error::Bounds),
            (0x41, 5, Error::Bounds),
            (0xf0, 0x1800005, Error::Bounds),
        ] {
            let mut cs = Cs { regs: [0; 64], events: Vec::new(), sticky: None };
            cs.regs[offset as usize / 4] = header;
            assert_eq!(program(&mut cs, addr, offset, Message::fixed(3, 0x91)), Err(error));
            assert!(cs.events.iter().all(|e| !e.0));
        }
    }
    #[test]
    fn msi_each_readback_failure_stops_writes() {
        let addr = PciAddr::new(0, 0, 1, 0).unwrap();
        // Enable cannot clear, MME cannot clear, mask cannot set, Enable cannot set.
        for (sticky, header, writes) in [
            ((0x40, 1 << 16, 1 << 16), 0x10005, 1),
            ((0x40, 0x70 << 16, 0x70 << 16), 0x700005, 2),
            ((0x4c, 1, 0), 0x1000005, 4),
            ((0x40, 1 << 16, 0), 5, 6),
        ] {
            let mut cs = Cs { regs: [0; 64], events: Vec::new(), sticky: Some(sticky) };
            cs.regs[16] = header;
            assert_eq!(program(&mut cs, addr, 0x40, Message::fixed(3, 0x91)), Err(Error::Readback));
            assert_eq!(cs.events.iter().filter(|e| e.0).count(), writes);
            assert!(!cs.events.last().unwrap().0);
        }
    }
    #[test]
    fn msi_capability_end_boundaries() {
        let addr = PciAddr::new(0, 0, 1, 0).unwrap();
        for (offset, header, accepted) in [
            (0xec, 0x1000005, true),
            (0xf0, 0x1000005, false),
            (0xf0, 0x800005, true),
            (0xf4, 0x800005, false),
            (0xf4, 5, true),
        ] {
            let mut cs = Cs { regs: [0; 64], events: Vec::new(), sticky: None };
            cs.regs[offset as usize / 4] = header;
            let result = program(&mut cs, addr, offset, Message::fixed(3, 0x91));
            if accepted {
                assert_eq!(result, Ok((header & 0x1000000 != 0).then_some(u16::from(offset) + 12)));
                assert_eq!(cs.regs[offset as usize / 4] & (1 << 16), 1 << 16);
            } else {
                assert_eq!(result, Err(Error::Bounds));
                assert!(cs.events.iter().all(|e| !e.0));
            }
        }
    }
}
