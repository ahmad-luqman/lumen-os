//! Linux VFIO no-IOMMU wire values and validated PCI region layout.
use crate::{VECTORS, irq};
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

impl Region {
    /// Passthrough requires ECAM at claim time.
    pub fn new(index: u32, bars: &[Option<Bar>; 6]) -> Option<Self> {
        let (size, flags) = match index {
            0..=5 => match bars[index as usize] {
                Some(Bar::Memory { size, .. }) => (size, READ_WRITE | if size >= PAGE { MMAP } else { 0 }),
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

    /// Decode without permitting a transfer to spill into another region.
    pub fn access(bars: &[Option<Bar>; 6], pos: u64, len: u64, map: bool) -> Option<(u32, u64)> {
        let index = (pos >> SHIFT) as u32;
        let region = Self::new(index, bars)?;
        let off = pos & ((1 << SHIFT) - 1);
        if len == 0 || off.checked_add(len)? > region.size || len > (1 << SHIFT) - off {
            return None;
        }
        if map {
            if region.flags & MMAP == 0 || !off.is_multiple_of(PAGE) {
                return None;
            }
        } else if index != CONFIG && (!matches!(len, 1 | 2 | 4 | 8) || !off.is_multiple_of(len)) {
            return None;
        }
        Some((index, off))
    }
}

/// (BAR, byte offset, full page span) in shadow allocation order.
pub fn shadow_regions(cap: Capability) -> [(u8, u64, u64); 2] {
    cap.regions().map(|(bar, off, len)| (bar, off, len.next_multiple_of(PAGE)))
}

/// The table and PBA each occupy whole private pages, including padding
/// and real entries beyond the guest's vector count. Table pages come first.
pub fn shadow_offset(cap: Capability, bar: u32, off: u64) -> Option<u64> {
    let mut base = 0;
    for (bir, start, span) in shadow_regions(cap) {
        if bar == u32::from(bir) && (start..start + span).contains(&off) {
            return Some(base + (off - start));
        }
        base += span;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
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
            assert_eq!(Region::new(index, &bars).unwrap().words(48), [48, flags, index, 0, lo, hi, 0, index * 256]);
        }
        assert!(Region::new(8, &bars).is_none());
        assert!(Region::new(u32::MAX, &bars).is_none());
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
            assert_eq!(Region::access(&bars, 0, size, true).is_some(), size == 4096);
            for width in [1, 2, 4, 8] {
                assert_eq!(Region::access(&bars, size - width, width, false), Some((0, size - width)));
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
                assert!(Region::access(&bars, off, len, map).is_none());
            }
        }
        assert_eq!(Region::access(&bars, PAGE, PAGE, true), None);
        assert_eq!(Region::access(&bars, PAGE, u64::MAX, true), None);
        bars[2] = Some(Bar::Memory { size: 8192, phys: 8192, is_64: false, prefetchable: false });
        for (len, map) in [(PAGE, true), (4, false)] {
            assert_eq!(Region::access(&bars, (2 << 40) + 4096, len, map), Some((2, 4096)));
        }
        let boundary = 1 << 40;
        bars[0] = Some(Bar::Memory { size: boundary * 2, phys: 0, is_64: true, prefetchable: false });
        assert_eq!(Region::access(&bars, boundary - PAGE, PAGE, true), Some((0, boundary - PAGE)));
        assert_eq!(Region::access(&bars, boundary - PAGE, PAGE + 1, true), None);
        assert_eq!(Region::access(&bars, (7 << 40) + 1, 4095, false), Some((7, 1)));
        assert!(Region::access(&bars, 7 << 40, 4096, true).is_none());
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
}
