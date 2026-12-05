//! Atomic resident-page reservations for a sandbox's address spaces (#657).

use core::sync::atomic::{AtomicBool, AtomicU64, Ordering};

/// Resident leaves plus lower-half page tables shared by a sandbox's processes.
/// Frame allocation and page-table locking belong to the caller.
#[derive(Debug)]
pub struct MemBudget {
    pub id: u64,
    pub limit_pages: u64,
    charged: AtomicU64,
    pub pending: AtomicBool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BudgetFull;

impl MemBudget {
    pub const fn new(id: u64, limit_pages: u64) -> Self {
        Self { id, limit_pages, charged: AtomicU64::new(0), pending: AtomicBool::new(false) }
    }

    pub fn charged(&self) -> u64 {
        self.charged.load(Ordering::Acquire)
    }

    /// Reserve before taking any frame. Refusal changes no state and allocates
    /// nothing. The token returns every unconsumed page on all exit paths.
    pub fn try_charge(&self, pages: u64) -> Result<Reservation<'_>, BudgetFull> {
        self.charged
            .try_update(Ordering::AcqRel, Ordering::Acquire, |old| {
                old.checked_add(pages).filter(|new| *new <= self.limit_pages)
            })
            .map_err(|_| BudgetFull)?;
        Ok(Reservation { budget: Some(self), remaining: pages })
    }

    /// Page-table accounting may exceed the limit; the next reservation sees
    /// it. This atomic operation is safe under the frame/page-table locks.
    pub fn charge_tables(&self, pages: u64) {
        self.charged.fetch_add(pages, Ordering::AcqRel);
    }

    pub fn uncharge(&self, pages: u64) {
        let before = self.charged.fetch_sub(pages, Ordering::AcqRel);
        assert!(before >= pages, "memory budget charge underflow");
    }
}

/// Ownership of reserved pages not yet transferred to resident leaves.
#[must_use]
pub struct Reservation<'a> {
    budget: Option<&'a MemBudget>,
    remaining: u64,
}

impl<'a> Reservation<'a> {
    pub fn new(budget: Option<&'a MemBudget>, pages: u64) -> Result<Self, BudgetFull> {
        match budget {
            Some(budget) => budget.try_charge(pages),
            None => Ok(Self { budget: None, remaining: pages }),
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
        if let Some(budget) = self.budget {
            budget.uncharge(self.remaining);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reservation_refunds_unused_and_preserves_consumed_pages() {
        let budget = MemBudget::new(1, 3);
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
}
