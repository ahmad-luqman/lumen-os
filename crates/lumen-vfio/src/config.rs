use lumen_pci::{Bar, command, msix, reg};

/// What SET_IRQS has programmed, independent of what userspace writes to config.
#[derive(Clone, Copy, Default)]
pub enum IrqState {
    #[default]
    Off,
    Msi(msix::Message),
    MsiX {
        function_mask: bool,
    },
}

/// The BAR shadow lasts across accesses. Each dword's sizing latch is
/// consumed once per read, including partial and unaligned reads.
pub struct ConfigFilter {
    bars: [u32; 6],
    masks: [u32; 6],
    sizing: [bool; 6],
    msi: Option<u8>,
    msix: Option<u8>,
}

const FIXED: u16 = command::MEMORY_SPACE | command::INTX_DISABLE;
const W1C: u32 = 0xf900_0000;

impl ConfigFilter {
    pub fn new(bars: [u32; 6], layout: &[Option<Bar>; 6], msi: Option<u8>, msix: Option<u8>) -> Self {
        let mut masks = [0; 6];
        for (i, bar) in layout.iter().enumerate() {
            match bar {
                Some(Bar::Memory { size, is_64, .. }) => {
                    let mask = size.wrapping_neg();
                    masks[i] = (mask as u32 & !15) | (bars[i] & 15);
                    if *is_64 && i < 5 {
                        masks[i + 1] = (mask >> 32) as u32
                    }
                }
                Some(Bar::Io { size, .. }) => masks[i] = (size.wrapping_neg() & !3) | (bars[i] & 3),
                _ => {}
            }
        }
        Self { bars, masks, sizing: [false; 6], msi, msix }
    }

    fn dword(&mut self, at: u16, real: u32, irq: IrqState, wide: bool) -> u32 {
        match at {
            reg::COMMAND => return real | u32::from(FIXED),
            0x10..=0x24 => {
                let i = ((at - reg::BAR0) / 4) as usize;
                return if core::mem::take(&mut self.sizing[i]) { self.masks[i] } else { self.bars[i] };
            }
            0x30 => return 0,
            reg::INTERRUPT => return real & !0xff00,
            _ => {}
        }
        if self.msix.map(u16::from) == Some(at) {
            let ctl = (real >> 16) as u16;
            let size = (ctl & msix::CONTROL_TABLE_SIZE).min(crate::VECTORS as u16 - 1);
            let flags = match irq {
                IrqState::MsiX { function_mask } => {
                    msix::CONTROL_ENABLE | if function_mask { msix::CONTROL_FUNCTION_MASK } else { 0 }
                }
                _ => 0,
            };
            return msix::with_control(real, (ctl & 0x3800) | size | flags);
        }
        if let Some(base) = self.msi {
            let msg = match irq {
                IrqState::Msi(msg) => msg,
                _ => msix::Message { address: 0, data: 0 },
            };
            match at.checked_sub(u16::from(base)) {
                Some(0) => return (real & !0xf0000) | ((matches!(irq, IrqState::Msi(_)) as u32) << 16),
                Some(4) => return msg.address as u32,
                Some(8) if wide => return (msg.address >> 32) as u32,
                Some(8 | 12) if at == u16::from(base) + if wide { 12 } else { 8 } => {
                    return (real & 0xffff_0000) | (msg.data & 0xffff);
                }
                _ => {}
            }
        }
        real
    }

    /// Read through a dword accessor under the caller's interrupt lock.
    /// Returns false for an out-of-range access without consuming any latch.
    pub fn read(&mut self, offset: u16, out: &mut [u8], irq: IrqState, mut real: impl FnMut(u16) -> u32) -> bool {
        if usize::from(offset) + out.len() > 4096 {
            return false;
        }
        let mut done = 0;
        while done < out.len() {
            let pos = offset + done as u16;
            let at = pos & !3;
            let lo = usize::from(pos & 3);
            let n = (4 - lo).min(out.len() - done);
            let wide = self.msi.is_some_and(|base| {
                matches!(at.checked_sub(u16::from(base)), Some(8 | 12)) && real(base.into()) & (1 << 23) != 0
            });
            let bytes = self.dword(at, real(at), irq, wide).to_le_bytes();
            out[done..done + n].copy_from_slice(&bytes[lo..lo + n]);
            done += n;
        }
        true
    }

    /// Apply a validated byte range and return the sole possible hardware
    /// write (COMMAND/STATUS). Unwritten W1C bits are always zero. The caller
    /// serializes the real command read and raw write with interrupt programming.
    pub fn write(&mut self, offset: u16, data: &[u8], command: u16) -> Option<u32> {
        let start = usize::from(offset);
        let end = start.checked_add(data.len())?;
        if end > 4096 || data.is_empty() {
            return None;
        }
        for (i, latch) in self.sizing.iter_mut().enumerate() {
            let at = 0x10 + i * 4;
            if start < at + 4 && end > at {
                *latch = start <= at && end >= at + 4 && data[at - start..at - start + 4] == [255; 4];
            }
        }
        let mut value = u32::from(command | FIXED);
        let mut changed = false;
        for at in start.max(4)..end.min(8) {
            let bits = u32::from(data[at - start]) << ((at - 4) * 8);
            if at == 4 {
                let master = u32::from(command::BUS_MASTER);
                value = (value & !master) | (bits & master);
                changed = true;
            }
            value |= bits & W1C;
        }
        (changed || value & W1C != 0).then_some(value)
    }
}
