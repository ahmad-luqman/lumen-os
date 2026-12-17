//! Linux VFIO size and SET_IRQS validation. An update is returned only
//! after every descriptor has been resolved, so errors preserve old bindings.
use crate::VECTORS;

pub const SET_IRQS_HEADER_SIZE: u32 = core::mem::size_of::<SetIrqs>() as u32;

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

/// The validated hardware range travels with the only snapshot it may publish.
#[derive(Debug, PartialEq, Eq)]
pub struct Prepared<T> {
    range: core::ops::Range<u32>,
    next: Active<T>,
}

impl<T> Prepared<T> {
    pub fn active(&self) -> &Active<T> {
        &self.next
    }

    pub fn into_active(self) -> Active<T> {
        self.next
    }

    pub fn is_empty(&self) -> bool {
        self.range.is_empty()
    }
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
    pub fn prepare<T>(
        self,
        advertised: u32,
        active: Option<Active<T>>,
        payload: &[u8],
        mut resolve: impl FnMut(i32) -> Result<T, Error>,
    ) -> Result<Option<Prepared<T>>, Error> {
        use Error::*;
        let bytes = self.payload_len(advertised)?;
        let Self { flags, index, start, count, .. } = self;
        let data = flags & 7;
        let action = flags & !7;
        let end = start + count;
        let prepared = |next| Some(Prepared { range: start..end, next });
        let payload = payload.get(..bytes).ok_or(Fault)?;
        if action != TRIGGER {
            return Err(NotTy);
        }
        if active.as_ref().is_some_and(|a| a.index != index) {
            return Err(Invalid);
        }
        if count == 0 {
            return match (data, active) {
                (DATA_NONE, Some(_)) => Ok(None),
                (DATA_EVENTFD, Some(a)) => Ok(prepared(a)),
                (DATA_EVENTFD, None) if start > 0 => Ok(prepared(Active::empty(index, start))),
                _ => Err(Invalid),
            };
        }
        if data != DATA_EVENTFD || active.as_ref().is_some_and(|a| end > a.size) {
            return Err(Invalid);
        }
        let mut next = active.unwrap_or_else(|| Active::empty(index, end));
        let fds = payload.as_chunks::<4>().0.iter().copied().map(i32::from_le_bytes);
        for (slot, fd) in next.bindings[start as usize..end as usize].iter_mut().zip(fds) {
            *slot = if fd < 0 { None } else { Some(resolve(fd)?) };
        }
        Ok(prepared(next))
    }
}

/// Every operation includes read-back. A failure can mean the write
/// succeeded but the resulting state could not be observed.
pub trait MsixTable {
    /// Hardware entry count, including entries hidden from the guest.
    fn entry_count(&self) -> u16;
    fn disable_msi(&self) -> bool;
    fn control(&self, enable: bool, masked: bool) -> bool;
    fn mask(&self, index: u16, masked: bool) -> bool;
    fn program_and_verify(&self, index: u16) -> bool;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UpdateError {
    Reverted,
    Unverified,
}

fn failed(restored: bool) -> UpdateError {
    if restored { UpdateError::Reverted } else { UpdateError::Unverified }
}

/// Single-message MSI. Each operation must verify its write by readback.
pub trait Msi {
    fn control(&self, enabled: bool) -> bool;
    fn mask(&self, masked: bool) -> bool;
    fn program_and_verify(&self) -> bool;
}

/// None disables MSI. An unbound slot stays enabled only with per-vector
/// masking. A failed mask or disable is itself a loss of verification, even
/// if a best-effort restoration succeeds. Never unmask after control fails.
pub fn set_msi(hw: &impl Msi, maskable: bool, old: Option<bool>, next: Option<bool>) -> Result<(), UpdateError> {
    use UpdateError::*;
    if old == next {
        return Ok(());
    }
    let enabled = |slot: Option<bool>| slot.is_some_and(|bound| maskable || bound);
    let verify = |ok: bool| ok.then_some(()).ok_or(Unverified);
    let restore = || {
        verify(hw.control(enabled(old)))?;
        verify(!maskable || hw.mask(old != Some(true)))
    };
    if old.is_none() && !hw.control(false) {
        return Err(Unverified);
    }
    if maskable {
        let rebind = old.is_some() && next.is_some();
        // Only an existing slot can go straight to its target mask.
        // Both initial programming and shutdown start masked.
        let masked = if rebind { next != Some(true) } else { true };
        if !hw.mask(masked) {
            // The write may have landed. Try to keep the previous route live,
            // but the failed readback already requires retirement.
            if old.is_some() {
                verify(hw.mask(old != Some(true)))?;
            }
            return Err(Unverified);
        }
        if rebind {
            return Ok(());
        }
    }
    if old.is_none() && !hw.program_and_verify() {
        // Control is still verified off. The next enable rewrites the entire message.
        return Err(Reverted);
    }
    if !hw.control(enabled(next)) {
        restore()?;
        return Err(if enabled(next) { Reverted } else { Unverified });
    }
    if maskable && next == Some(true) && !hw.mask(false) {
        // A failed unmask on first enable must leave delivery disabled.
        restore()?;
        return Err(Unverified);
    }
    Ok(())
}

fn unmask_bound<T>(hw: &impl MsixTable, active: &Active<T>, range: core::ops::Range<u32>) -> bool {
    range.into_iter().all(|i| active.bindings[i as usize].is_none() || hw.mask(i as u16, false))
}

fn restore<T>(hw: &impl MsixTable, old: &Active<T>, range: core::ops::Range<u32>) -> bool {
    range.into_iter().all(|i| hw.mask(i as u16, old.bindings[i as usize].is_none()))
}

/// Run under the delivery lock. Publish the prepared bindings only on
/// success. Unverified recovery requires retiring this session on release.
pub fn enable_msix<T>(hw: &impl MsixTable, next: &Active<T>) -> Result<(), UpdateError> {
    if !hw.disable_msi() {
        return Err(UpdateError::Unverified);
    }
    if hw.control(true, true)
        && (0..hw.entry_count()).all(|i| hw.mask(i, true))
        && (0..next.size as u16).all(|i| hw.program_and_verify(i))
        && hw.control(true, false)
        && unmask_bound(hw, next, 0..next.size)
    {
        return Ok(());
    }
    Err(failed(hw.control(false, true)))
}

pub fn disable_msix<T>(hw: &impl MsixTable, old: &Active<T>) -> Result<(), UpdateError> {
    let range = 0..old.size;
    if !range.clone().all(|i| hw.mask(i as u16, true)) {
        return Err(failed(restore(hw, old, range)));
    }
    if !hw.control(false, true) {
        // A bad read-back may follow a successful disable. Restore both
        // control bits before permitting any entry to deliver again.
        return Err(failed(hw.control(true, false) && restore(hw, old, range)));
    }
    Ok(())
}

pub fn rebind_msix<T>(hw: &impl MsixTable, old: &Active<T>, update: &Prepared<T>) -> Result<(), UpdateError> {
    let range = update.range.clone();
    let next = &update.next;
    if range.clone().all(|i| hw.mask(i as u16, true)) && unmask_bound(hw, next, range.clone()) {
        return Ok(());
    }
    Err(failed(restore(hw, old, range)))
}

#[cfg(test)]
mod programming {
    extern crate std;
    use super::*;
    use UpdateError::*;
    use core::cell::RefCell;
    use std::vec::Vec;

    #[derive(Clone, Copy, PartialEq, Eq, Debug)]
    enum Op {
        DisableMsi,
        Control(bool, bool),
        Mask(u16, bool),
        Program(u16),
    }
    use Op::*;
    const ON: Op = Control(true, false);
    const MASKED: Op = Control(true, true);
    const OFF: Op = Control(false, true);

    // QEMU igb exposes ten hardware entries behind the eight-vector ABI.
    const ENTRIES: u16 = 10;

    struct State {
        control: Op,
        masks: [bool; ENTRIES as usize],
        log: Vec<Op>,
        // Each fault either loses the write or fails its read-back.
        faults: Vec<(Op, bool)>,
    }
    struct Table(RefCell<State>);
    impl Table {
        fn new(control: Op, faults: &[(Op, bool)]) -> Self {
            let mut masks = [true; ENTRIES as usize];
            if control == ON {
                masks[0] = false;
                masks[2] = false;
            }
            Self(RefCell::new(State { control, masks, log: Vec::new(), faults: faults.into() }))
        }
        fn step(&self, op: Op) -> bool {
            let mut s = self.0.borrow_mut();
            s.log.push(op);
            let fault = s.faults.first().is_some_and(|f| f.0 == op);
            if fault && !s.faults.remove(0).1 {
                return false;
            }
            match op {
                Control(..) => s.control = op,
                Mask(i, m) => s.masks[i as usize] = m,
                _ => {}
            }
            !fault
        }
        fn check_active(&self) {
            let s = self.0.borrow();
            assert!(s.faults.is_empty());
            assert_eq!(s.control, ON);
            assert_eq!(&s.masks[..3], &[false, true, false]);
            assert!(s.masks[3..].iter().all(|&masked| masked));
        }
    }
    impl MsixTable for Table {
        fn entry_count(&self) -> u16 {
            ENTRIES
        }
        fn disable_msi(&self) -> bool {
            self.step(DisableMsi)
        }
        fn control(&self, e: bool, m: bool) -> bool {
            self.step(Control(e, m))
        }
        fn mask(&self, i: u16, m: bool) -> bool {
            self.step(Mask(i, m))
        }
        fn program_and_verify(&self, i: u16) -> bool {
            self.step(Program(i))
        }
    }

    impl Msi for Table {
        fn control(&self, enabled: bool) -> bool {
            self.step(if enabled { ON } else { OFF })
        }
        fn mask(&self, masked: bool) -> bool {
            self.step(Mask(0, masked))
        }
        fn program_and_verify(&self) -> bool {
            self.step(Program(0))
        }
    }

    #[test]
    fn msi_programming_and_verified_enable_recovery() {
        let live = Some(true);
        let hole = Some(false);
        let mask = Mask(0, true);
        let unmask = Mask(0, false);
        let table = Table::new(OFF, &[]);
        assert_eq!(set_msi(&table, true, None, live), Ok(()));
        assert_eq!(set_msi(&table, true, live, live), Ok(()));
        assert_eq!(set_msi(&table, true, live, hole), Ok(()));
        assert_eq!(set_msi(&table, true, hole, live), Ok(()));
        assert_eq!(set_msi(&table, true, live, None), Ok(()));
        assert_eq!(table.0.borrow().log, [OFF, mask, Program(0), ON, unmask, mask, unmask, mask, OFF]);
        let table = Table::new(OFF, &[]);
        assert_eq!(set_msi(&table, false, None, hole), Ok(()));
        assert_eq!(set_msi(&table, false, hole, live), Ok(()));
        assert_eq!(set_msi(&table, false, live, hole), Ok(()));
        assert_eq!(table.0.borrow().log, [OFF, Program(0), OFF, ON, OFF]);

        for readback in [true, false] {
            for maskable in [false, true] {
                for op in [OFF, Program(0), ON] {
                    let table = Table::new(OFF, &[(op, readback)]);
                    let err = if op == OFF { Unverified } else { Reverted };
                    assert_eq!(set_msi(&table, maskable, None, live), Err(err));
                    let state = table.0.borrow();
                    assert!(state.faults.is_empty());
                    assert_eq!(state.control, OFF);
                    assert!(state.masks[0]);
                }
                let table = Table::new(OFF, &[(ON, true), (OFF, readback)]);
                assert_eq!(set_msi(&table, maskable, None, live), Err(Unverified));
                assert_eq!(table.0.borrow().log.last(), Some(&OFF));
                let table = Table::new(ON, &[(OFF, readback)]);
                assert_eq!(set_msi(&table, maskable, live, None), Err(Unverified));
                table.check_active();
            }
        }
    }

    #[test]
    fn msi_failed_masks_and_failed_rollback_retire_the_route() {
        let live = Some(true);
        let hole = Some(false);
        let mask = Mask(0, true);
        let unmask = Mask(0, false);
        for readback in [true, false] {
            // Without masking, changing a live slot into a hole is a disable.
            let table = Table::new(ON, &[(OFF, readback)]);
            assert_eq!(set_msi(&table, false, live, hole), Err(Unverified));
            assert_eq!(table.0.borrow().log, [OFF, ON]);
            let table = Table::new(OFF, &[(ON, true), (OFF, readback)]);
            assert_eq!(set_msi(&table, false, hole, live), Err(Unverified));
            assert_eq!(table.0.borrow().log, [ON, OFF]);
            for (old, next, op) in
                [(None, live, mask), (None, live, unmask), (live, None, mask), (live, hole, mask), (hole, live, unmask)]
            {
                let table = Table::new(if old.is_some() { ON } else { OFF }, &[(op, readback)]);
                assert_eq!(set_msi(&table, true, old, next), Err(Unverified));
                let state = table.0.borrow();
                assert!(state.faults.is_empty());
                assert_eq!(state.control, if old.is_some() { ON } else { OFF });
                assert_eq!(state.masks[0], old != live);
            }
            for (old, next, op, rollback) in [
                (None, live, ON, mask),
                (None, live, unmask, OFF),
                (None, live, unmask, mask),
                (live, None, OFF, ON),
                (live, None, OFF, unmask),
                (live, None, mask, unmask),
                (hole, live, unmask, mask),
                (live, hole, mask, unmask),
            ] {
                let table = Table::new(if old.is_some() { ON } else { OFF }, &[(op, true), (rollback, readback)]);
                assert_eq!(set_msi(&table, true, old, next), Err(Unverified));
                let state = table.0.borrow();
                assert!(state.faults.is_empty());
                assert_eq!(state.log.last(), Some(&rollback));
            }
        }
    }

    fn active() -> Active<i32> {
        let mut a = Active::empty(MSIX, 3);
        a.bindings[0] = Some(1);
        a.bindings[2] = Some(2);
        a
    }

    #[test]
    fn enable_masks_stale_entries_beyond_the_guest_limit() {
        let table = Table::new(OFF, &[]);
        table.0.borrow_mut().masks[8..10].fill(false);
        assert_eq!(enable_msix(&table, &active()), Ok(()));
        table.check_active();
    }

    #[test]
    fn all_entries_masked_before_programming_and_bad_readback_disables() {
        let table = Table::new(OFF, &[]);
        table.0.borrow_mut().masks.fill(false);
        assert_eq!(enable_msix(&table, &active()), Ok(()));
        table.check_active();
        assert_eq!(
            table.0.borrow().log,
            [
                DisableMsi,
                MASKED,
                Mask(0, true),
                Mask(1, true),
                Mask(2, true),
                Mask(3, true),
                Mask(4, true),
                Mask(5, true),
                Mask(6, true),
                Mask(7, true),
                Mask(8, true),
                Mask(9, true),
                Program(0),
                Program(1),
                Program(2),
                ON,
                Mask(0, false),
                Mask(2, false)
            ]
        );
        let table = Table::new(OFF, &[(DisableMsi, true)]);
        assert_eq!(enable_msix(&table, &active()), Err(Unverified));
        assert_eq!(table.0.borrow().log, [DisableMsi]);
        for op in [MASKED, Mask(4, true), Mask(8, true), Mask(9, true), Program(1), ON, Mask(2, false)] {
            for readback in [false, true] {
                let table = Table::new(OFF, &[(op, readback)]);
                assert_eq!(enable_msix(&table, &active()), Err(Reverted));
                let s = table.0.borrow();
                assert!(s.faults.is_empty());
                assert_eq!(s.control, OFF);
                assert_eq!(s.log.last(), Some(&OFF));
                if matches!(op, Mask(_, true)) {
                    assert!(!s.log.iter().any(|op| matches!(op, Program(_))));
                }
            }
        }
        let table = Table::new(OFF, &[(Program(1), true), (OFF, false)]);
        assert_eq!(enable_msix(&table, &active()), Err(Unverified));
    }

    #[test]
    fn disable_restores_control_before_masks_or_fails_closed() {
        let table = Table::new(ON, &[]);
        assert_eq!(disable_msix(&table, &active()), Ok(()));
        assert_eq!(table.0.borrow().control, OFF);
        assert_eq!(table.0.borrow().masks, [true; ENTRIES as usize]);
        for op in [Mask(2, true), OFF] {
            for readback in [false, true] {
                let table = Table::new(ON, &[(op, readback)]);
                assert_eq!(disable_msix(&table, &active()), Err(Reverted));
                table.check_active();
                if op == OFF {
                    assert!(table.0.borrow().log.ends_with(&[OFF, ON, Mask(0, false), Mask(1, true), Mask(2, false)]));
                }
            }
        }
        for op in [ON, Mask(0, false)] {
            let table = Table::new(ON, &[(OFF, true), (op, true)]);
            assert_eq!(disable_msix(&table, &active()), Err(Unverified));
            if op == ON {
                assert_eq!(table.0.borrow().log, [Mask(0, true), Mask(1, true), Mask(2, true), OFF, ON]);
            }
        }
        let table = Table::new(ON, &[(Mask(2, true), true), (Mask(0, false), false)]);
        assert_eq!(disable_msix(&table, &active()), Err(Unverified));
        assert!(table.0.borrow().faults.is_empty());
    }

    #[test]
    fn rebind_only_touches_the_prepared_range() {
        let req = SetIrqs { argsz: 24, flags: TRIGGER | DATA_EVENTFD, index: MSIX, start: 1, count: 1 };
        let old = active();
        let next = req.prepare(5, Some(old.clone()), &42i32.to_le_bytes(), Ok).unwrap().unwrap();
        let table = Table::new(ON, &[]);
        assert_eq!(rebind_msix(&table, &old, &next), Ok(()));
        assert_eq!(table.0.borrow().log, [Mask(1, true), Mask(1, false)]);
        for readback in [false, true] {
            let table = Table::new(ON, &[(Mask(1, false), readback)]);
            assert_eq!(rebind_msix(&table, &old, &next), Err(Reverted));
            assert_eq!(table.0.borrow().log, [Mask(1, true), Mask(1, false), Mask(1, true)]);
            table.check_active();
        }
    }

    #[test]
    fn rebind_checks_each_mask_and_restores_holes() {
        let req = SetIrqs { argsz: 28, flags: TRIGGER | DATA_EVENTFD, index: MSIX, start: 0, count: 2 };
        let old = active();
        let next = req.prepare(5, Some(old.clone()), &[0; 8], Ok).unwrap().unwrap();
        for op in [Mask(0, true), Mask(1, true), Mask(0, false), Mask(1, false)] {
            for readback in [false, true] {
                let table = Table::new(ON, &[(op, readback)]);
                assert_eq!(rebind_msix(&table, &old, &next), Err(Reverted));
                table.check_active();
            }
        }
        let table = Table::new(ON, &[(Mask(1, false), false), (Mask(0, false), false)]);
        assert_eq!(rebind_msix(&table, &old, &next), Err(Unverified));
        let table = Table::new(ON, &[]);
        assert_eq!(rebind_msix(&table, &old, &next), Ok(()));
        assert_eq!(table.0.borrow().log, [Mask(0, true), Mask(1, true), Mask(0, false), Mask(1, false)]);
    }
}
