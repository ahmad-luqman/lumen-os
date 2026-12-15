//! Linux VFIO size and SET_IRQS validation. An update is returned only
//! after every descriptor has been resolved, so errors preserve old bindings.
use crate::VECTORS;

const SET_IRQS_HEADER_SIZE: u32 = core::mem::size_of::<SetIrqs>() as u32;

#[derive(Clone, Copy)]
pub enum Request {
    GroupStatus,
    Info,
    RegionInfo,
    IrqInfo,
    SetIrqs,
}

impl Request {
    pub fn accepts(self, argsz: u32) -> bool {
        argsz
            >= match self {
                Self::GroupStatus => 8,
                Self::Info | Self::IrqInfo => 16,
                Self::RegionInfo => 32,
                Self::SetIrqs => SET_IRQS_HEADER_SIZE,
            }
    }
}

pub const MSI: u32 = 1;
pub const MSIX: u32 = 2;
pub const DATA_NONE: u32 = 1;
pub const DATA_BOOL: u32 = 2;
pub const DATA_EVENTFD: u32 = 4;
pub const MASK: u32 = 8;
pub const UNMASK: u32 = 16;
pub const TRIGGER: u32 = 32;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct SetIrqs {
    pub argsz: u32,
    pub flags: u32,
    pub index: u32,
    pub start: u32,
    pub count: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Active<T> {
    index: u32,
    size: u32,
    bindings: [Option<T>; VECTORS],
}

impl<T> Active<T> {
    fn empty(index: u32, size: u32) -> Self {
        Self { index, size, bindings: core::array::from_fn(|_| None) }
    }

    pub fn index(&self) -> u32 {
        self.index
    }

    pub fn size(&self) -> u32 {
        self.size
    }

    pub fn bindings(&self) -> &[Option<T>; VECTORS] {
        &self.bindings
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid,
    NotTy,
    BadFd,
    Fault,
}

impl SetIrqs {
    /// Validate the fixed header before touching any trailing user bytes.
    pub fn payload_len(self, advertised: u32) -> Result<usize, Error> {
        use Error::Invalid;
        let Self { argsz, flags, index, start, count } = self;
        let limit = match index {
            MSI => advertised.min(1),
            MSIX => advertised.min(VECTORS as u32),
            _ => return Err(Invalid),
        };
        let end = start.checked_add(count).ok_or(Invalid)?;
        let data = flags & 7;
        let action = flags & !7;
        if !Request::SetIrqs.accepts(argsz)
            || start >= limit
            || end > limit
            || !matches!(data, DATA_NONE | DATA_BOOL | DATA_EVENTFD)
            || !matches!(action, MASK | UNMASK | TRIGGER)
        {
            return Err(Invalid);
        }
        // count is bounded by the hardware limit above.
        let bytes = match data {
            DATA_EVENTFD => 4 * count,
            DATA_BOOL => count,
            _ => 0,
        };
        if argsz < SET_IRQS_HEADER_SIZE + bytes {
            return Err(Invalid);
        }
        Ok(bytes as usize)
    }

    /// `payload` contains the accessible bytes following the header. Validate
    /// its size before dispatching the action or inspecting active bindings.
    /// `advertised` is this index's count. `resolve` distinguishes a closed
    /// descriptor (BadFd) from a file of the wrong kind (Invalid).
    pub fn prepare<T: Clone>(
        self,
        advertised: u32,
        active: Option<&Active<T>>,
        payload: &[u8],
        mut resolve: impl FnMut(i32) -> Result<T, Error>,
    ) -> Result<Option<Active<T>>, Error> {
        use Error::*;
        let bytes = self.payload_len(advertised)?;
        let Self { flags, index, start, count, .. } = self;
        let data = flags & 7;
        let action = flags & !7;
        let end = start + count;
        let payload = payload.get(..bytes).ok_or(Fault)?;
        if action != TRIGGER {
            return Err(NotTy);
        }
        if active.is_some_and(|a| a.index != index) {
            return Err(Invalid);
        }
        if count == 0 {
            return match (data, active) {
                (DATA_NONE, Some(_)) => Ok(None),
                (DATA_EVENTFD, Some(a)) => Ok(Some(a.clone())),
                (DATA_EVENTFD, None) if start > 0 => Ok(Some(Active::empty(index, start))),
                _ => Err(Invalid),
            };
        }
        if data != DATA_EVENTFD || active.is_some_and(|a| end > a.size) {
            return Err(Invalid);
        }
        let mut next = active.cloned().unwrap_or_else(|| Active::empty(index, end));
        let fds = payload.as_chunks::<4>().0.iter().copied().map(i32::from_le_bytes);
        for (slot, fd) in next.bindings[start as usize..end as usize].iter_mut().zip(fds) {
            *slot = if fd < 0 { None } else { Some(resolve(fd)?) };
        }
        Ok(Some(next))
    }
}

/// Checked hardware operations for the first MSI-X enable. The caller
/// holds the interrupt lock and unmasks bound entries only after success.
pub trait MsixTable {
    fn disable_msi(&self) -> bool;
    fn control(&self, enable: bool, masked: bool) -> bool;
    fn mask(&self, index: u16);
    fn program_and_verify(&self, index: u16) -> bool;
}

pub fn enable_msix(hw: &impl MsixTable, real: u16, active: u16) -> bool {
    if !hw.disable_msi() {
        return false;
    }
    if hw.control(true, true) {
        for i in 0..real {
            hw.mask(i);
        }
        if (0..active).all(|i| hw.program_and_verify(i)) && hw.control(true, false) {
            return true;
        }
    }
    hw.control(false, true);
    false
}

#[cfg(test)]
mod programming {
    extern crate std;
    use super::*;
    use core::cell::RefCell;
    use std::vec::Vec;
    struct Table(RefCell<Vec<u16>>, bool);
    impl MsixTable for Table {
        fn disable_msi(&self) -> bool {
            self.0.borrow_mut().push(100);
            true
        }
        fn control(&self, e: bool, m: bool) -> bool {
            self.0.borrow_mut().push(200 + 2 * u16::from(e) + u16::from(m));
            true
        }
        fn mask(&self, i: u16) {
            self.0.borrow_mut().push(i)
        }
        fn program_and_verify(&self, i: u16) -> bool {
            self.0.borrow_mut().push(300 + i);
            i != 1 || self.1
        }
    }
    #[test]
    fn all_entries_masked_before_programming_and_bad_readback_disables() {
        for success in [false, true] {
            let table = Table(RefCell::default(), success);
            assert_eq!(enable_msix(&table, 5, 3), success);
            let log = table.0.into_inner();
            assert_eq!(&log[..9], &[100, 203, 0, 1, 2, 3, 4, 300, 301]);
            assert_eq!(&log[9..], if success { &[302, 202][..] } else { &[201][..] });
        }
    }
}
