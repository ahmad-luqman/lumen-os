//! PCI passthrough policy. No device access, user copies or descriptor ownership.
#![no_std]

mod config;
pub mod irq;
pub use config::{ConfigFilter, IrqState};
use lumen_pci::{Bar, DeviceInfo, PciAddr, msix};

pub const GROUPS: usize = 4;
pub const VECTORS: usize = 8;
const NVME: (u16, u16) = (0x1b36, 0x0010);

/// Facts that cannot be learned from a capability list.
pub struct Model {
    pub id: (u16, u16),
    pub classes: &'static [[u8; 3]],
    pub reliable_flr: bool,
    pub dedicated_msix_pages: bool,
}

/// QEMU NVMe. The actual offsets, BAR numbers and extents still need checking.
pub const VALIDATED: &[Model] =
    &[Model { id: NVME, classes: &[[1, 8, 2]], reliable_flr: true, dedicated_msix_pages: true }];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Selection {
    pub addr: PciAddr,
    pub id: (u16, u16),
}

impl Selection {
    /// Parse exactly ssss:bb:dd.f@vvvv:dddd. Invalid entries still occupy their group position.
    pub fn parse(group: usize, entry: &str) -> Option<Self> {
        fn hex(s: &str, n: usize) -> Option<u16> {
            if s.len() != n || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
                return None;
            }
            u16::from_str_radix(s, 16).ok()
        }
        if group >= GROUPS {
            return None;
        }
        let (bdf, id) = entry.split_once('@')?;
        let (seg, bdf) = bdf.split_once(':')?;
        let (bus, df) = bdf.split_once(':')?;
        let (dev, func) = df.split_once('.')?;
        let (vendor, device) = id.split_once(':')?;
        Some(Self {
            addr: PciAddr::new(hex(seg, 4)?, hex(bus, 2)? as u8, hex(dev, 2)? as u8, hex(func, 1)? as u8)?,
            id: (hex(vendor, 4)?, hex(device, 4)?),
        })
    }

    pub fn check(self, d: &DeviceInfo) -> Result<(), &'static str> {
        if d.addr != self.addr || self.id != (d.vendor, d.device) {
            return Err("BDF or ID mismatch");
        }
        if matches!(d.class, 3 | 6) {
            return Err("display or bridge");
        }
        if d.class == 1 && self.id != NVME {
            return Err("protected storage");
        }
        let model = VALIDATED.iter().find(|m| m.id == self.id).ok_or("unvalidated model")?;
        if !model.reliable_flr
            || !model.dedicated_msix_pages
            || !model.classes.contains(&[d.class, d.subclass, d.prog_if])
        {
            return Err("unvalidated class or layout");
        }
        if !d.probeable() {
            return Err("incomplete capabilities");
        }
        Ok(())
    }
}

pub fn memory_mib(value: Option<&str>) -> Option<usize> {
    let Some(s) = value else { return Some(128) };
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok().filter(|m| (16..=512).contains(m))
}

/// Reject partial pages and aliases before any table access. The full real table
/// and PBA matter, including entries beyond the eight advertised to the guest.
pub fn dedicated_pages(cap: msix::Capability, bars: &[Option<Bar>; 6]) -> bool {
    let regions = cap.regions();
    let [(a, x, n), (b, y, m)] = regions;
    (a != b || x + n <= y || y + m <= x)
        && regions.into_iter().all(|(bir, start, len)| {
            let Some(Some(Bar::Memory { phys, size, .. })) = bars.get(bir as usize) else { return false };
            phys.is_multiple_of(4096) && start.is_multiple_of(4096) && start + len.next_multiple_of(4096) <= *size
        })
}

/// The extended capability chain may be sparse or cyclic. Only a clean
/// termination proves there are no active VFs.
pub fn no_vfs(mut read: impl FnMut(u16) -> u32) -> bool {
    let mut at = 0x100;
    for _ in 0..(4096 - 256) / 4 {
        if !(0x100..=0xffc).contains(&at) || at & 3 != 0 {
            return false;
        }
        let header = read(at);
        if header == u32::MAX {
            return false;
        }
        if header as u16 == 0x10 && (at > 0xfe8 || read(at + 0x10) as u16 != 0 || read(at + 8) & 1 != 0) {
            return false;
        }
        at = (header >> 20) as u16;
        if at == 0 {
            return true;
        }
    }
    false
}

/// Each operation includes its readback. Reset waits for config access to
/// return, and restore checks all six BAR dwords before enabling decoding.
pub trait Function {
    fn stop_dma(&mut self) -> bool;
    fn disable_irqs(&mut self) -> bool;
    fn flr(&mut self) -> bool;
    fn restore_bars(&mut self) -> bool;
    fn enable_memory(&mut self) -> bool;
}

/// Only a completed reset permits reuse. Quarantine retains the block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Release {
    Free,
    Quarantined(&'static str),
}

impl Release {
    pub fn run(f: &mut impl Function) -> Self {
        if !f.stop_dma() {
            Self::Quarantined("bus master")
        } else if !f.disable_irqs() {
            Self::Quarantined("interrupts")
        } else if !f.flr() {
            Self::Quarantined("FLR")
        } else if !f.restore_bars() {
            Self::Quarantined("BAR restore")
        } else if !f.enable_memory() {
            Self::Quarantined("command")
        } else {
            Self::Free
        }
    }

    pub fn keeps_block(self) -> bool {
        self != Self::Free
    }
}

/// Check for conflicts in the same address space. Memory-map entries
/// supplied here are all non-reserved ranges (base, length).
pub fn check_bars(
    d: &DeviceInfo,
    devices: &[DeviceInfo],
    map: impl Iterator<Item = (u64, u64)> + Clone,
) -> Result<(), &'static str> {
    fn extent(bar: &Bar) -> Option<(bool, u64, u64)> {
        match *bar {
            Bar::Memory { phys, size, .. } => Some((true, phys, size)),
            Bar::Io { port, size } => Some((false, port.into(), size.into())),
            _ => None,
        }
    }
    for bar in d.bars.iter().flatten() {
        let Some((mem, base, len)) = extent(bar) else { return Err("invalid BAR") };
        let end = base.checked_add(len).ok_or("BAR overflow")?;
        let overlaps = |start: u64, size: u64| size != 0 && start < end && start.saturating_add(size) > base;
        if mem && map.clone().any(|(start, size)| overlaps(start, size)) {
            return Err("BAR overlaps boot memory");
        }
        if devices
            .iter()
            .filter(|other| other.addr != d.addr)
            .flat_map(|other| other.bars.iter().flatten())
            .filter_map(extent)
            .any(|(memory, start, size)| mem == memory && overlaps(start, size))
        {
            return Err("BAR overlaps another function");
        }
    }
    Ok(())
}

/// PCIe Device Capabilities bit 28 advertises Function Level Reset.
pub fn check_capabilities(
    header: u8,
    device_caps: Option<u32>,
    no_vfs: bool,
    msix: Option<msix::Capability>,
    bars: &[Option<Bar>; 6],
) -> Result<msix::Capability, &'static str> {
    if header & 0x7f != 0 {
        return Err("not a type-0 header");
    }
    if !device_caps.is_some_and(|bits| bits != u32::MAX && bits & (1 << 28) != 0) {
        return Err("no FLR");
    }
    if !no_vfs {
        return Err("active VFs or bad extended capabilities");
    }
    msix.filter(|cap| dedicated_pages(*cap, bars)).ok_or("invalid MSI-X pages")
}

#[cfg(test)]
mod tests;
