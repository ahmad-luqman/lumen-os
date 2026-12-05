//! Atomic resident-page reservations for a sandbox's address spaces (#657).

use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Resident leaves plus lower-half page tables shared by a sandbox's processes.
/// Frame allocation and page-table locking belong to the caller.
#[derive(Debug)]
pub struct MemBudget {
    pub id: u64,
    pub limit_pages: u64,
    charged: AtomicU64,
    pending: AtomicBool,
    retiring: AtomicU64,
    warnings: RateLimit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BudgetFull;

impl MemBudget {
    pub const fn new(id: u64, limit_pages: u64) -> Self {
        Self {
            id,
            limit_pages,
            charged: AtomicU64::new(0),
            pending: AtomicBool::new(false),
            retiring: AtomicU64::new(0),
            warnings: RateLimit::new(),
        }
    }

    pub fn pending(&self) -> bool {
        self.pending.load(Ordering::SeqCst) || self.retiring.load(Ordering::SeqCst) != 0
    }
    /// Global victims in this budget remain visible after Process::mm is taken.
    pub fn begin_retiring(&self) {
        self.retiring.fetch_add(1, Ordering::SeqCst);
    }
    pub fn end_retiring(&self) {
        assert!(self.retiring.fetch_sub(1, Ordering::SeqCst) > 0);
    }
    pub fn begin_oom(&self) -> bool {
        !self.pending.swap(true, Ordering::SeqCst)
    }
    pub fn end_oom(&self) {
        self.pending.store(false, Ordering::SeqCst);
    }
    pub fn admit_warning(&self, now: u64) -> Option<u64> {
        self.warnings.admit(now)
    }

    /// Limit in KiB for the x86-64 4 KiB charging unit.
    pub fn limit_kb(&self) -> u64 {
        self.limit_pages.saturating_mul(4)
    }

    pub fn charged(&self) -> u64 {
        self.charged.load(Ordering::Acquire)
    }

    /// Reserve before taking any frame. Refusal changes no state and allocates
    /// nothing. The token returns every unconsumed page on all exit paths.
    pub fn try_charge(&self, pages: u64) -> Result<Reservation<'_>, BudgetFull> {
        if pages == 0 {
            return Ok(Reservation { budget: Some(self), remaining: 0, moving: false });
        }
        self.charged
            .try_update(Ordering::AcqRel, Ordering::Acquire, |old| {
                old.checked_add(pages).filter(|new| *new <= self.limit_pages)
            })
            .map_err(|_| BudgetFull)?;
        Ok(Reservation { budget: Some(self), remaining: pages, moving: false })
    }

    /// Page-table accounting may exceed the limit; the next reservation sees
    /// it. This atomic operation is safe under the frame/page-table locks.
    pub(crate) fn charge_tables(&self, pages: u64) {
        self.charged.fetch_add(pages, Ordering::AcqRel);
    }

    pub(crate) fn uncharge(&self, pages: u64) {
        let before = self.charged.fetch_sub(pages, Ordering::AcqRel);
        assert!(before >= pages, "memory budget charge underflow");
    }
}

/// Ownership of reserved pages not yet transferred to resident leaves.
#[must_use]
pub struct Reservation<'a> {
    budget: Option<&'a MemBudget>,
    remaining: u64,
    moving: bool,
}

impl<'a> Reservation<'a> {
    pub fn new(budget: Option<&'a MemBudget>, pages: u64) -> Result<Self, BudgetFull> {
        match budget {
            Some(budget) => budget.try_charge(pages),
            None => Ok(Self { budget: None, remaining: pages, moving: false }),
        }
    }

    pub fn belongs_to(&self, budget: Option<&MemBudget>) -> bool {
        match (self.budget, budget) {
            (Some(a), Some(b)) => core::ptr::eq(a, b),
            (None, None) => true,
            _ => false,
        }
    }

    /// Transfer exactly one reservation to a newly installed resident leaf.
    pub fn consume(&mut self) {
        assert!(self.remaining > 0, "mapping without a reservation");
        self.remaining -= 1;
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        if let Some(budget) = self.budget.filter(|_| !self.moving) {
            budget.uncharge(self.remaining);
        }
    }
}

/// A charge-neutral replacement of existing leaves, never a reservation for
/// additional resident memory. Retire old leaves (or rollback aliases) with
/// `PageCharges::remove_moved` exactly once per installed replacement.
#[must_use]
pub struct MovingReservation<'a>(Reservation<'a>);

mod sealed {
    pub trait Sealed {}
}
/// A leaf-installation token. Fresh anonymous allocation accepts `Reservation`;
/// replacement paths also accept the distinct `MovingReservation` token.
pub trait LeafReservation: sealed::Sealed {
    fn install_into(&mut self, charges: &PageCharges);
}
impl sealed::Sealed for Reservation<'_> {}
impl sealed::Sealed for MovingReservation<'_> {}
impl LeafReservation for Reservation<'_> {
    fn install_into(&mut self, charges: &PageCharges) {
        debug_assert!(self.belongs_to(charges.budget.as_deref()));
        self.consume();
        charges.resident.fetch_add(1, Ordering::Relaxed);
    }
}
impl LeafReservation for MovingReservation<'_> {
    fn install_into(&mut self, charges: &PageCharges) {
        self.0.install_into(charges);
    }
}

/// One address space's resident and table charges. Only installations consume
/// reservations; removals and table teardown refund the recorded ownership.
pub struct PageCharges {
    budget: Option<Arc<MemBudget>>,
    resident: AtomicU64,
    tables: AtomicU64,
}
impl PageCharges {
    pub fn new(budget: Option<Arc<MemBudget>>) -> Self {
        Self { budget, resident: AtomicU64::new(0), tables: AtomicU64::new(0) }
    }
    pub fn budget(&self) -> Option<&Arc<MemBudget>> {
        self.budget.as_ref()
    }
    pub fn resident(&self) -> u64 {
        self.resident.load(Ordering::Relaxed)
    }
    pub fn tables(&self) -> u64 {
        self.tables.load(Ordering::Relaxed)
    }
    pub fn install(&self, token: &mut impl LeafReservation) {
        token.install_into(self);
    }
    /// Temporarily alias or replace existing leaves. The token cannot be used
    /// by fresh anonymous allocation, which requires an ordinary Reservation.
    /// Remove old leaves or rollback aliases with `remove_moved`, not `remove`.
    pub fn moving(&self, pages: u64) -> MovingReservation<'_> {
        assert!(pages <= self.resident());
        MovingReservation(Reservation { budget: self.budget.as_deref(), remaining: pages, moving: true })
    }
    pub fn remove_moved(&self) {
        let before = self.resident.fetch_sub(1, Ordering::Relaxed);
        assert!(before > 0, "resident charge underflow");
    }
    pub fn remove(&self) {
        self.remove_moved();
        if let Some(b) = &self.budget {
            b.uncharge(1);
        }
    }
    /// Called only after a lower-half table frame was allocated.
    pub fn table_allocated(&self) {
        self.tables.fetch_add(1, Ordering::Relaxed);
        if let Some(b) = &self.budget {
            b.charge_tables(1);
        }
    }
    pub fn clear_tables(&self) {
        let n = self.tables.swap(0, Ordering::Relaxed);
        if let Some(b) = &self.budget {
            b.uncharge(n);
        }
    }
}

/// One-second admission with an exact count of suppressed events. Callers
/// supply monotonic nanoseconds; no clock, allocation or blocking is required.
#[derive(Debug)]
pub struct RateLimit {
    last: AtomicU64,
    suppressed: AtomicU64,
}
impl RateLimit {
    pub const fn new() -> Self {
        Self { last: AtomicU64::new(0), suppressed: AtomicU64::new(0) }
    }
    pub fn admit(&self, now: u64) -> Option<u64> {
        let now = now.saturating_add(1);
        let last = self.last.load(Ordering::Relaxed);
        if admission_due(now, last)
            && self.last.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_ok()
        {
            Some(self.suppressed.swap(0, Ordering::Relaxed))
        } else {
            self.suppressed.fetch_add(1, Ordering::Relaxed);
            None
        }
    }
}
impl Default for RateLimit {
    fn default() -> Self {
        Self::new()
    }
}
/// Pure admission with a zero last tick reserved for "never admitted".
pub fn admission_due(now: u64, last_tick: u64) -> bool {
    last_tick == 0 || now.saturating_sub(last_tick) >= 1_000_000_000
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reservation_identity_and_unbudgeted_consumption() {
        let a = MemBudget::new(7, 2);
        let b = MemBudget::new(7, 2);
        let token = Reservation::new(Some(&a), 2).unwrap();
        assert!(token.belongs_to(Some(&a)));
        assert!(!token.belongs_to(Some(&b)));
        assert!(!token.belongs_to(None));
        let mut unbudgeted = Reservation::new(None, 2).unwrap();
        assert!(unbudgeted.belongs_to(None));
        assert!(!unbudgeted.belongs_to(Some(&a)));
        let charges = PageCharges::new(None);
        charges.install(&mut unbudgeted);
        charges.install(&mut unbudgeted);
        assert_eq!(charges.resident(), 2);
        assert_eq!(unbudgeted.remaining, 0);
        charges.remove();
        charges.remove();
    }
    #[test]
    fn clearing_tables_twice_refunds_once() {
        let b = Arc::new(MemBudget::new(7, 2));
        let a = PageCharges::new(Some(b.clone()));
        a.table_allocated();
        a.table_allocated();
        assert_eq!(b.charged(), 2);
        a.clear_tables();
        assert_eq!(b.charged(), 0);
        assert_eq!(a.tables(), 0);
        a.clear_tables();
        assert_eq!(b.charged(), 0);
    }
    #[test]
    #[should_panic]
    fn moving_cannot_cover_more_than_resident_leaves() {
        let a = PageCharges::new(None);
        let _token = a.moving(1);
    }
    #[test]
    fn reservation_refunds_unused_and_preserves_consumed_pages() {
        let budget = MemBudget::new(1, 3);
        assert_eq!(budget.limit_kb(), 12);
        {
            let mut token = budget.try_charge(3).unwrap();
            token.consume();
            assert_eq!(budget.charged(), 3);
            assert!(budget.try_charge(1).is_err());
            assert_eq!(budget.charged(), 3);
        }
        assert_eq!(budget.charged(), 1);
        budget.uncharge(1);
        assert_eq!(budget.charged(), 0);
    }

    #[test]
    fn table_overage_and_overflow_refuse_without_mutation() {
        let budget = MemBudget::new(2, 1);
        budget.charge_tables(2);
        drop(budget.try_charge(0).unwrap());
        assert!(budget.try_charge(1).is_err());
        assert_eq!(budget.charged(), 2);
        budget.uncharge(2);
        let huge = MemBudget::new(3, u64::MAX);
        let held = huge.try_charge(u64::MAX).unwrap();
        assert!(huge.try_charge(1).is_err());
        assert_eq!(huge.charged(), u64::MAX);
        drop(held);
        assert_eq!(huge.charged(), 0);
    }

    #[test]
    fn concurrent_reservations_never_exceed_limit() {
        use std::sync::{Arc, Barrier};
        let budget = Arc::new(MemBudget::new(4, 7));
        let ready = Arc::new(Barrier::new(16));
        let finish = Arc::new(Barrier::new(16));
        let threads: std::vec::Vec<_> = (0..16)
            .map(|_| {
                let (budget, ready, finish) = (budget.clone(), ready.clone(), finish.clone());
                std::thread::spawn(move || {
                    ready.wait();
                    let token = budget.try_charge(1).ok();
                    finish.wait();
                    let success = token.is_some();
                    drop(token);
                    success
                })
            })
            .collect();
        let successes = threads.into_iter().map(|t| usize::from(t.join().unwrap())).sum::<usize>();
        assert_eq!(successes, 7);
        assert_eq!(budget.charged(), 0);
    }
    #[test]
    fn rate_limit_admission_boundaries_and_suppressed_count() {
        assert!(admission_due(1, 0));
        assert!(!admission_due(1, 1));
        assert!(!admission_due(1_000_000_000, 1));
        assert!(admission_due(1_000_000_001, 1));
        assert!(!admission_due(0, 10));
        let limiter = RateLimit::new();
        assert_eq!(limiter.admit(0), Some(0));
        assert_eq!(limiter.admit(0), None);
        assert_eq!(limiter.admit(999_999_999), None);
        assert_eq!(limiter.admit(1_000_000_000), Some(2));
        assert_eq!(limiter.admit(2_000_000_000), Some(0));
    }
    #[test]
    fn moving_charges_never_double_charge_and_rollback_balances() {
        let b = Arc::new(MemBudget::new(1, 4));
        let a = PageCharges::new(Some(b.clone()));
        let mut r = b.try_charge(4).unwrap();
        for _ in 0..4 {
            a.install(&mut r);
        }
        {
            let mut moving = a.moving(4);
            for _ in 0..2 {
                a.install(&mut moving);
            }
            for _ in 0..2 {
                a.remove_moved();
            }
            // Two unconsumed move credits must not refund real source pages.
        }
        assert_eq!(a.resident(), 4);
        assert_eq!(b.charged(), 4);
        {
            let mut moving = a.moving(4);
            for _ in 0..4 {
                a.install(&mut moving);
            }
            for _ in 0..4 {
                a.remove_moved();
            }
        }
        assert_eq!(a.resident(), 4);
        assert_eq!(b.charged(), 4);
        for _ in 0..4 {
            a.remove();
        }
        assert_eq!(b.charged(), 0);
    }
}
