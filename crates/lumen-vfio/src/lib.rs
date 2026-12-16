//! PCI passthrough policy. No device access, user copies or descriptor ownership.
#![no_std]

pub mod abi;
mod config;
pub mod irq;
pub use config::{Command, ConfigFilter, InterruptCaps, IrqState, UnreadableCommand};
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

/// The actual offsets, BAR numbers and extents still need checking.
pub const VALIDATED: &[Model] = &[
    Model { id: NVME, classes: &[[1, 8, 2]], reliable_flr: true, dedicated_msix_pages: true },
    // QEMU 82576 uses BAR0 MMIO and dedicated table/PBA pages in BAR3.
    Model { id: (0x8086, 0x10c9), classes: &[[2, 0, 0]], reliable_flr: true, dedicated_msix_pages: true },
];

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

pub const DMA_MIB: core::ops::RangeInclusive<usize> = 16..=512;
pub const DMA_SIZE_ERROR: &str = "expected 16..512 MiB";

pub fn memory_mib(value: Option<&str>) -> Option<usize> {
    let Some(s) = value else { return Some(128) };
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok().filter(|m| DMA_MIB.contains(m))
}

/// Reject partial pages and aliases before any table access. The full real table
/// and PBA matter, including entries beyond the eight advertised to the guest.
pub fn dedicated_pages(cap: msix::Capability, bars: &[Option<Bar>; 6]) -> bool {
    // The full pages are reserved, even when only part of the last
    // page holds entries. Another BAR can decode the same physical bytes.
    let pages = abi::shadow_regions(cap).map(|(bir, offset, span)| {
        let Some(Bar::Memory { phys, size, .. }) = bars.get(bir as usize)? else { return None };
        let start = phys.checked_add(offset)?;
        if !start.is_multiple_of(abi::PAGE) || !offset.is_multiple_of(abi::PAGE) || offset + span > *size {
            return None;
        }
        let end = start.checked_add(span)?;
        for (i, bar) in bars.iter().enumerate() {
            if i != usize::from(bir)
                && let Some(Bar::Memory { phys, size, .. }) = bar
                && *phys < end
                && phys.checked_add(*size)? > start
            {
                return None;
            }
        }
        Some(start..end)
    });
    let [Some(table), Some(pba)] = pages else { return false };
    table.end <= pba.start || pba.end <= table.start
}

/// Only a policy refusal can leave a function available for native probing.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum InspectionError {
    Refused(&'static str),
    Quarantined(&'static str),
}

use InspectionError::{Quarantined, Refused};

/// Compare both halves of each memory address and the port of each I/O
/// BAR. A newly decoding slot would also invalidate the registry's ranges.
pub fn check_snapshot(layout: &[Option<Bar>; 6], words: &[u32; 6]) -> Result<(), InspectionError> {
    if words.contains(&u32::MAX) {
        return Err(Quarantined("unreadable BAR"));
    }
    let mut i = 0;
    while i < words.len() {
        let low = words[i];
        let matches = match layout[i] {
            Some(Bar::Memory { phys, is_64, prefetchable, .. }) => {
                let high = if is_64 {
                    i += 1;
                    u64::from(*words.get(i).ok_or(Quarantined("missing upper BAR"))?) << 32
                } else {
                    0
                };
                let attributes = (u32::from(is_64) << 2) | (u32::from(prefetchable) << 3);
                low & 15 == attributes && high | u64::from(low & !15) == phys
            }
            Some(Bar::Io { port, .. }) => low == port | 1,
            None => low == 0,
            _ => return Err(Refused("invalid BAR")),
        };
        if !matches {
            return Err(Quarantined("BAR changed"));
        }
        i += 1;
    }
    Ok(())
}

/// The extended capability chain may be sparse or cyclic. Only a clean
/// termination proves there are no active VFs.
pub fn no_vfs(mut read: impl FnMut(u16) -> u32) -> Result<bool, InspectionError> {
    let mut checked = |at| {
        let value = read(at);
        if value == u32::MAX { Err(Quarantined("unreadable extended capability")) } else { Ok(value) }
    };
    let mut at = 0x100;
    for _ in 0..(4096 - 256) / 4 {
        if !(0x100..=0xffc).contains(&at) || at & 3 != 0 {
            return Err(Refused("bad extended capability"));
        }
        let header = checked(at)?;
        if header as u16 == 0x10 {
            if at > 0xfec {
                return Err(Refused("short SR-IOV capability"));
            }
            let num_vfs = checked(at + 0x10)? as u16;
            let control = checked(at + 8)?;
            if num_vfs != 0 || control & 1 != 0 {
                return Ok(false);
            }
        }
        at = (header >> 20) as u16;
        if at == 0 {
            return Ok(true);
        }
    }
    Err(Refused("cyclic extended capabilities"))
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
#[must_use = "a failed reset must quarantine the device and retain the DMA block"]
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
    device_caps: u32,
    no_vfs: Result<bool, InspectionError>,
    msix: msix::Capability,
    bars: &[Option<Bar>; 6],
) -> Result<msix::Capability, InspectionError> {
    if header == u8::MAX || device_caps == u32::MAX {
        return Err(Quarantined("unreadable PCIe capability"));
    }
    let no_vfs = no_vfs?;
    if header & 0x7f != 0 {
        return Err(Refused("not a type-0 header"));
    }
    if device_caps & (1 << 28) == 0 {
        return Err(Refused("no FLR"));
    }
    if !no_vfs {
        return Err(Refused("active VFs"));
    }
    dedicated_pages(msix, bars).then_some(msix).ok_or(Refused("invalid MSI-X pages"))
}

#[cfg(test)]
mod tests;
