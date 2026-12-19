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
#[derive(Debug, PartialEq, Eq)]
pub struct Model {
    pub id: (u16, u16),
    pub classes: &'static [[u8; 3]],
    pub reliable_flr: bool,
    pub layout: Layout,
}

/// Only an exact identity and layout match for a mixed model permits
/// forwarding live registers on MSI-X pages. Both layouts allocate the
/// shadow as two page-rounded spans, table first.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout {
    /// Route both full spans to the shadow, including padding.
    Dedicated,
    /// Route only the exact table and PBA bytes to the shadow. Forward
    /// accesses in `live` windows to hardware and refuse the remaining padding.
    Mixed {
        /// Subsystem vendor and device IDs.
        subsystem: (u16, u16),
        /// PCI revision ID.
        revision: u8,
        /// Index of the single memory BAR containing both MSI-X structures.
        bar: u8,
        /// Size of that BAR in bytes.
        size: u64,
        /// Page-aligned byte offset of the table within the BAR.
        table: u32,
        /// Page-aligned byte offset of the pending bit array within the BAR.
        pba: u32,
        /// Real table size, including entries hidden from the guest.
        entries: u16,
        /// Sorted, disjoint, half-open `[lo, hi)` BAR byte ranges forwarded
        /// to hardware on protected pages, outside the table and PBA bytes.
        live: &'static [(u64, u64)],
    },
}

impl Layout {
    /// Whether this BAR shares MSI-X pages with live registers.
    pub fn mixed_bar(self, index: u32) -> bool {
        matches!(self, Self::Mixed { bar, .. } if u32::from(bar) == index)
    }
}

/// Provisional AX211 layout (#729, checklist A0). Probe e85cafa493 supplies
/// the offsets. iwl-csr.h's CSR_MSIX_* include IVAR up to 0x28be.
pub const AX211: Layout = Layout::Mixed {
    subsystem: (0x8086, 0x0094),
    revision: 0x11,
    bar: 0,
    size: 0x4000,
    table: 0x2000,
    pba: 0x3000,
    entries: 16,
    live: &[(0x2800, 0x28c0)],
};

/// The actual offsets, BAR numbers and extents still need checking.
pub const VALIDATED: &[Model] = &[
    Model { id: NVME, classes: &[[1, 8, 2]], reliable_flr: true, layout: Layout::Dedicated },
    // QEMU 82576 uses BAR0 MMIO and dedicated table/PBA pages in BAR3.
    Model { id: (0x8086, 0x10c9), classes: &[[2, 0, 0]], reliable_flr: true, layout: Layout::Dedicated },
    Model { id: (0x8086, 0x7a70), classes: &[[2, 0x80, 0]], reliable_flr: true, layout: AX211 },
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

    pub fn model(self) -> Option<&'static Model> {
        VALIDATED.iter().find(|m| m.id == self.id)
    }

    pub fn check(self, d: &DeviceInfo) -> Result<&'static Model, &'static str> {
        if d.addr != self.addr || self.id != (d.vendor, d.device) {
            return Err("BDF or ID mismatch");
        }
        if matches!(d.class, 3 | 6) {
            return Err("display or bridge");
        }
        if d.class == 1 && self.id != NVME {
            return Err("protected storage");
        }
        let model = self.model().ok_or("unvalidated model")?;
        if !model.reliable_flr || !model.classes.contains(&[d.class, d.subclass, d.prog_if]) {
            return Err("unvalidated class or layout");
        }
        if !d.probeable() {
            return Err("incomplete capabilities");
        }
        if let Layout::Mixed { subsystem, revision, bar, size, .. } = model.layout {
            if d.subsystem != subsystem || d.revision != revision {
                return Err("unexpected subsystem or revision");
            }
            if !matches!(d.bars[usize::from(bar)], Some(Bar::Memory {
                size: bytes, is_64: true, prefetchable: false, ..
            }) if bytes == size)
                || d.bars.iter().flatten().count() != 1
            {
                return Err("unexpected BAR layout");
            }
        }
        Ok(model)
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
pub fn exclusive_pages(cap: msix::Capability, bars: &[Option<Bar>; 6]) -> bool {
    // Check full pages for both layouts. Even padding must have no alias.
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
/// A readable mismatch refuses a mixed layout at preflight and quarantines
/// a dedicated one. After DMA stop the caller quarantines either layout.
pub fn check_snapshot(layout: Layout, bars: &[Option<Bar>; 6], words: &[u32; 6]) -> Result<(), InspectionError> {
    if words.contains(&u32::MAX) {
        return Err(Quarantined("unreadable BAR"));
    }
    let mut i = 0;
    while i < words.len() {
        let low = words[i];
        let matches = match bars[i] {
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
            return Err(match layout {
                Layout::Mixed { .. } => Refused("BAR changed"),
                Layout::Dedicated => Quarantined("BAR changed"),
            });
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

/// Require FLR (PCIe Device Capabilities bit 28), no active VFs and
/// exclusive pages. A mixed layout also fixes both locations and the real count.
pub fn check_capabilities(
    layout: Layout,
    header: u8,
    device_caps: u32,
    no_vfs: Result<bool, InspectionError>,
    msix: msix::Capability,
    bars: &[Option<Bar>; 6],
) -> Result<msix::Capability, InspectionError> {
    if header == u8::MAX {
        return Err(Quarantined("unreadable header"));
    }
    if device_caps == u32::MAX {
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
    if let Layout::Mixed { bar, table, pba, entries, .. } = layout
        && (msix.table != (msix::Location { bir: bar, offset: table })
            || msix.pba != (msix::Location { bir: bar, offset: pba })
            || msix.table_size() != entries)
    {
        return Err(Refused("unexpected MSI-X layout"));
    }
    exclusive_pages(msix, bars).then_some(msix).ok_or(Refused("invalid MSI-X pages"))
}

#[cfg(test)]
mod tests;
