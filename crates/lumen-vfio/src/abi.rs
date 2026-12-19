//! Linux VFIO no-IOMMU wire values and validated PCI region layout.
use crate::{Layout, VECTORS, irq};
use lumen_pci::{Bar, msix::Capability};

pub const API_VERSION: u32 = 0x3b64;
pub const CHECK_EXTENSION: u32 = 0x3b65;
pub const SET_IOMMU: u32 = 0x3b66;
pub const GROUP_STATUS: u32 = 0x3b67;
pub const SET_CONTAINER: u32 = 0x3b68;
pub const UNSET_CONTAINER: u32 = 0x3b69;
pub const GET_DEVICE_FD: u32 = 0x3b6a;
pub const GET_INFO: u32 = 0x3b6b;
pub const GET_REGION_INFO: u32 = 0x3b6c;
pub const GET_IRQ_INFO: u32 = 0x3b6d;
pub const SET_IRQS: u32 = 0x3b6e;
pub const RESET: u32 = 0x3b6f;
pub const DMA_INFO: u32 = 0x80104c01;
pub const NOIOMMU: u64 = 8;
pub const SHIFT: u32 = 40;
pub const CONFIG: u32 = 7;
pub const PAGE: u64 = 4096;
pub const MMAP: u32 = 4;
const READ_WRITE: u32 = 3;

/// The final two words are cap_offset and padding.
pub fn info(argsz: u32) -> [u32; 6] {
    [argsz, 2, 9, 5, 0, 0]
}

pub fn irq_count(index: u32, msi: bool, msix: u16) -> Option<u32> {
    match index {
        irq::MSI => Some(u32::from(msi)),
        irq::MSIX => Some(u32::from(msix).min(VECTORS as u32)),
        0 | 3 | 4 => Some(0),
        _ => None,
    }
}

pub fn irq_info(argsz: u32, index: u32, msi: bool, msix: u16) -> Option<[u32; 4]> {
    let flags = if matches!(index, irq::MSI | irq::MSIX) { 1 | 8 } else { 0 };
    Some([argsz, flags, index, irq_count(index, msi, msix)?])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Region {
    pub index: u32,
    pub flags: u32,
    pub size: u64,
}

/// Why VFIO region admission failed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AccessError {
    /// Invalid index, range, width or alignment, or an ineligible region (EINVAL).
    Invalid,
    /// An otherwise valid mapping on a mixed BAR has no user pages (ENODEV).
    Unmappable,
}

impl Region {
    /// Region info advertises MMAP only for page-sized or larger memory
    /// BARs that the layout allows users to map. Mixed BARs omit MMAP.
    pub fn new(index: u32, bars: &[Option<Bar>; 6], layout: Layout) -> Option<Self> {
        let (size, flags) = match index {
            0..=5 => match bars[index as usize] {
                Some(Bar::Memory { size, .. }) => {
                    (size, READ_WRITE | if size >= PAGE && !layout.mixed_bar(index) { MMAP } else { 0 })
                }
                _ => (0, 0),
            },
            6 => (0, 0),
            CONFIG => (4096, READ_WRITE),
            _ => return None,
        };
        Some(Self { index, flags, size })
    }

    pub fn words(self, argsz: u32) -> [u32; 8] {
        [argsz, self.flags, self.index, 0, self.size as u32, (self.size >> 32) as u32, 0, self.index << (SHIFT - 32)]
    }

    /// Decode one in-bounds request without spilling into another region.
    /// Mapping checks the BAR index, minimum size and page-aligned offset
    /// before a missing MMAP flag can return [`AccessError::Unmappable`].
    /// Transfers pass `map = false` and never return `Unmappable`.
    pub fn access(
        bars: &[Option<Bar>; 6],
        layout: Layout,
        pos: u64,
        len: u64,
        map: bool,
    ) -> Result<(u32, u64), AccessError> {
        use AccessError::*;
        let index = (pos >> SHIFT) as u32;
        let region = Self::new(index, bars, layout).ok_or(Invalid)?;
        let off = pos & ((1 << SHIFT) - 1);
        if len == 0 || len > (1 << SHIFT) - off || off + len > region.size {
            return Err(Invalid);
        }
        if map {
            if index > 5 || region.size < PAGE || !off.is_multiple_of(PAGE) {
                return Err(Invalid);
            }
            if region.flags & MMAP == 0 {
                return Err(Unmappable);
            }
        } else if index != CONFIG && !valid_mmio(off, len) {
            return Err(Invalid);
        }
        Ok((index, off))
    }
}

fn valid_mmio(off: u64, len: u64) -> bool {
    matches!(len, 1 | 2 | 4 | 8) && off.is_multiple_of(len)
}

/// (BAR, byte offset, full page span) in shadow allocation order.
pub fn shadow_regions(cap: Capability) -> [(u8, u64, u64); 2] {
    cap.regions().map(|(bar, off, len)| (bar, off, len.next_multiple_of(PAGE)))
}

/// Destination of an entire BAR transfer or page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BarTarget {
    /// The device's registers at the requested BAR offset.
    Hardware,
    /// Byte offset in the table-first shadow allocation.
    Shadow(u64),
}

/// Resolve one transfer within a claimed memory BAR. Use the real `cap`
/// validated by [`crate::check_capabilities`] for this `layout`. Invalid
/// accesses, protected gaps and transfers crossing a boundary return `None`.
pub fn bar_access(layout: Layout, cap: Capability, bar: u32, size: u64, off: u64, len: u64) -> Option<BarTarget> {
    let end = off.checked_add(len)?;
    if bar > 5 || end > size || !valid_mmio(off, len) {
        return None;
    }
    classify(layout, cap, bar, off, end)
}

/// Resolve a page within an admitted BAR. Mixed BARs have no user pages,
/// including pages outside the table and PBA.
pub fn bar_page(layout: Layout, cap: Capability, bar: u32, off: u64) -> Option<BarTarget> {
    if bar > 5 || !off.is_multiple_of(PAGE) || layout.mixed_bar(bar) {
        return None;
    }
    classify(layout, cap, bar, off, off.checked_add(PAGE)?)
}

/// Classify a nonempty byte interval independently of MMIO alignment.
/// The real table size includes entries hidden by the config filter.
fn classify(layout: Layout, cap: Capability, bar: u32, off: u64, end: u64) -> Option<BarTarget> {
    let mut base = 0;
    for (bir, start, bytes) in cap.regions() {
        let span = bytes.next_multiple_of(PAGE);
        let limit = start + span;
        if bar == u32::from(bir) && off < limit && end > start {
            if off < start || end > limit {
                return None;
            }
            if let Layout::Mixed { live, .. } = layout
                && end > start + bytes
            {
                if off >= start + bytes && live.iter().any(|&(lo, hi)| lo <= off && end <= hi) {
                    return Some(BarTarget::Hardware);
                }
                return None;
            }
            return Some(BarTarget::Shadow(base + off - start));
        }
        base += span;
    }
    Some(BarTarget::Hardware)
}

#[cfg(test)]
mod tests {
    use super::*;
    use Layout::Dedicated;
    #[test]
    fn pci_info_and_region_wire_layout() {
        let mut bars = [None; 6];
        bars[0] = Some(Bar::Memory { size: 1 << 33, phys: 1 << 33, is_64: true, prefetchable: false });
        bars[2] = Some(Bar::Memory { size: 256, phys: 4096, is_64: false, prefetchable: false });
        bars[3] = Some(Bar::Io { port: 128, size: 32 });
        assert_eq!(info(24), [24, 2, 9, 5, 0, 0]);
        for (index, flags, lo, hi) in [
            (0, 7, 0, 2),
            (1, 0, 0, 0),
            (2, 3, 256, 0),
            (3, 0, 0, 0),
            (4, 0, 0, 0),
            (5, 0, 0, 0),
            (6, 0, 0, 0),
            (7, 3, 4096, 0),
        ] {
            assert_eq!(
                Region::new(index, &bars, Dedicated).unwrap().words(48),
                [48, flags, index, 0, lo, hi, 0, index * 256]
            );
        }
        assert!(Region::new(8, &bars, Dedicated).is_none());
        assert!(Region::new(u32::MAX, &bars, Dedicated).is_none());
        for (i, n) in [0, 1, 8, 0, 0].into_iter().enumerate() {
            let i = i as u32;
            assert_eq!(irq_info(16, i, true, 65), Some([16, if n == 0 { 0 } else { 9 }, i, n]));
        }
        assert_eq!(irq_info(16, 1, false, 3), Some([16, 9, 1, 0]));
        assert_eq!(irq_info(16, 2, false, 3), Some([16, 9, 2, 3]));
        assert_eq!(irq_info(16, 5, true, 8), None);
    }

    #[test]
    fn mmio_width_alignment_and_mapping_bounds() {
        let mut bars = [None; 6];
        for size in [256, 4096] {
            bars[0] = Some(Bar::Memory { size, phys: 4096, is_64: false, prefetchable: false });
            assert_eq!(Region::access(&bars, Dedicated, 0, size, true).is_ok(), size == 4096);
            for width in [1, 2, 4, 8] {
                assert_eq!(Region::access(&bars, Dedicated, size - width, width, false), Ok((0, size - width)));
            }
            for (off, len, map) in [
                (1, 2, false),
                (0, 3, false),
                (0, 16, false),
                (0, 0, false),
                (0, size + 1, true),
                (size, 1, false),
                (1, 1, true),
                (0, u64::MAX, true),
                (u64::MAX, 1, false),
            ] {
                assert!(Region::access(&bars, Dedicated, off, len, map).is_err());
            }
        }
        assert_eq!(Region::access(&bars, Dedicated, PAGE, PAGE, true), Err(AccessError::Invalid));
        assert_eq!(Region::access(&bars, Dedicated, PAGE, u64::MAX, true), Err(AccessError::Invalid));
        bars[2] = Some(Bar::Memory { size: 8192, phys: 8192, is_64: false, prefetchable: false });
        for (len, map) in [(PAGE, true), (4, false)] {
            assert_eq!(Region::access(&bars, Dedicated, (2 << 40) + 4096, len, map), Ok((2, 4096)));
        }
        let boundary = 1 << 40;
        bars[0] = Some(Bar::Memory { size: boundary * 2, phys: 0, is_64: true, prefetchable: false });
        assert_eq!(Region::access(&bars, Dedicated, boundary - PAGE, PAGE, true), Ok((0, boundary - PAGE)));
        assert_eq!(Region::access(&bars, Dedicated, boundary - PAGE, PAGE + 1, true), Err(AccessError::Invalid));
        assert_eq!(Region::access(&bars, Dedicated, (7 << 40) + 1, 4095, false), Ok((7, 1)));
        assert!(Region::access(&bars, Dedicated, 7 << 40, 4096, true).is_err());
    }

    #[test]
    fn shadow_covers_padding_and_only_the_selected_bars() {
        use lumen_pci::msix::Location;
        let c = Capability {
            offset: 64,
            control: 256,
            table: Location { bir: 0, offset: 4096 },
            pba: Location { bir: 2, offset: 4096 },
        };
        let exact = Capability { control: 255, ..c };
        assert_eq!(shadow_regions(exact), [(0, 4096, 4096), (2, 4096, 4096)]);
        assert_eq!(shadow_regions(c), [(0, 4096, 8192), (2, 4096, 4096)]);
        let shadow_offset = |cap, bar, off| match classify(Dedicated, cap, bar, off, off + 1).unwrap() {
            BarTarget::Hardware => None,
            BarTarget::Shadow(delta) => Some(delta),
        };
        assert_eq!(bar_page(Dedicated, c, 0, 8192), Some(BarTarget::Shadow(PAGE)));
        assert_eq!(bar_page(Dedicated, c, 2, PAGE), Some(BarTarget::Shadow(2 * PAGE)));
        assert_eq!(bar_page(Dedicated, c, 1, PAGE), Some(BarTarget::Hardware));
        assert_eq!(shadow_offset(exact, 0, 8192), None);
        assert_eq!(shadow_offset(exact, 2, 4096), Some(4096));
        for (bar, off, expected) in [
            (0, 4095, None),
            (0, 4096, Some(0)),
            (0, 12287, Some(8191)),
            (0, 12288, None),
            (2, 4096, Some(8192)),
            (2, 8191, Some(12287)),
            (2, 8192, None),
            (1, 4096, None),
        ] {
            assert_eq!(shadow_offset(c, bar, off), expected);
        }
    }

    #[test]
    fn validated_live_windows_avoid_msix_extents() {
        use lumen_pci::msix::Location;

        for model in crate::VALIDATED {
            let Layout::Mixed { bar, size, table, pba, entries, live, .. } = model.layout else { continue };
            let id = model.id;
            assert!(bar <= 5 && size >= PAGE && size.is_power_of_two(), "{id:04x?}");
            assert!((1..=2048).contains(&entries), "{id:04x?}");
            let cap = Capability {
                offset: 0,
                control: entries - 1,
                table: Location { bir: bar, offset: table },
                pba: Location { bir: bar, offset: pba },
            };
            let pages = shadow_regions(cap).map(|(_, start, span)| start..start + span);
            let extents = cap.regions().map(|(_, start, len)| start..start + len);
            for (extent, page) in extents.iter().zip(&pages) {
                assert!(page.start.is_multiple_of(PAGE) && page.end <= size, "{id:04x?}: {page:#x?}");
                assert!(!extent.is_empty() && extent.end <= page.end, "{id:04x?}: {extent:#x?}");
            }
            assert!(pages[0].end <= pages[1].start || pages[1].end <= pages[0].start, "{id:04x?}");
            assert!(!live.is_empty(), "{id:04x?}");
            let mut previous_end = 0;
            for &(lo, hi) in live {
                assert!(previous_end <= lo && lo < hi && hi <= size, "{id:04x?}: {lo:#x}..{hi:#x}");
                assert!(lo.is_multiple_of(8) && hi.is_multiple_of(8), "{id:04x?}: {lo:#x}..{hi:#x}");
                assert!(
                    extents.iter().zip(&pages).any(|(extent, page)| extent.end <= lo && hi <= page.end),
                    "{id:04x?}: {lo:#x}..{hi:#x} outside protected page padding"
                );
                previous_end = hi;
            }
        }
    }

    #[test]
    fn mixed_msix_ranges() {
        use BarTarget::{Hardware, Shadow};
        use lumen_pci::msix::Location;

        let layout = crate::AX211;
        let cap = Capability {
            offset: 0x50,
            control: 15,
            table: Location { bir: 0, offset: 0x2000 },
            pba: Location { bir: 0, offset: 0x3000 },
        };
        assert_eq!(shadow_regions(cap), [(0, 0x2000, PAGE), (0, 0x3000, PAGE)]);
        for off in [0, PAGE, 2 * PAGE, 3 * PAGE] {
            assert_eq!(bar_page(layout, cap, 0, off), None);
            assert_eq!(bar_page(layout, cap, 2, off), Some(Hardware));
        }
        let access = |bar, off, len| bar_access(layout, cap, bar, 0x4000, off, len);
        for off in 0..0x4000 {
            let expected = match off {
                0..0x2000 | 0x2800..0x28c0 => Some(Hardware),
                0x2000..0x2100 => Some(Shadow(off - 0x2000)),
                0x3000..0x3008 => Some(Shadow(PAGE + off - 0x3000)),
                _ => None,
            };
            assert_eq!(access(0, off, 1), expected, "{off:#x}");
            assert_eq!(access(2, off, 1), Some(Hardware));
        }
        for edge in [0x2000, 0x2100, 0x2800, 0x28c0, 0x3000, 0x3008, 0x4000] {
            assert_eq!(classify(layout, cap, 0, edge - 1, edge + 1), None);
        }
        // Even a bad model cannot forward a transfer across the table or page end.
        let mut overlap = layout;
        let Layout::Mixed { live, .. } = &mut overlap else { unreachable!() };
        *live = &[(0x20f0, 0x2110)];
        assert_eq!(classify(overlap, cap, 0, 0x20f8, 0x2108), None);
        assert_eq!(classify(overlap, cap, 0, 0x2100, 0x2108), Some(Hardware));
        let Layout::Mixed { live, .. } = &mut overlap else { unreachable!() };
        *live = &[(0x2ff0, 0x3010)];
        assert_eq!(classify(overlap, cap, 0, 0x2ff8, 0x3008), None);
        for width in [1, 2, 4, 8] {
            assert_eq!(access(0, 0x2100 - width, width), Some(Shadow(256 - width)));
            assert_eq!(access(0, 0x3008 - width, width), Some(Shadow(PAGE + 8 - width)));
            assert_eq!(access(0, 0x28c0 - width, width), Some(Hardware));
        }
        for (off, len) in
            [(0, 0), (0x2800, 3), (0x2800, 16), (0x2001, 4), (0x2801, 2), (0x4000, 1), (u64::MAX, 1), (8, u64::MAX)]
        {
            assert_eq!(access(0, off, len), None);
        }
        assert_eq!(access(6, 0, 1), None);
    }
}
