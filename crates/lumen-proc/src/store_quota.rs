//! Bounded snapshot write-request accounting (#663), serialized by the caller.

use alloc::vec::Vec;
use core::ops::Range;

/// A volume's successful layer transitions. The snap gate keeps this snapshot
/// stable throughout admission and the associated write.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Epoch {
    pub seal: u64,
    pub reset: u64,
    pub active: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Full,
    NoMemory,
}

/// A sorted set costs 16 bytes per charged page, with capacity bounded by the
/// limit. Charges survive a seal; keys do not. Undo/commit reset both lazily.
/// Callers must serialize the entire admission, write and accounting commit.
pub struct StoreQuota {
    limit: u64,
    charged: u64,
    epoch: Epoch,
    pages: Vec<(u64, u64)>,
}

impl StoreQuota {
    pub const fn new(limit_blocks: u64) -> Self {
        Self { limit: limit_blocks, charged: 0, epoch: Epoch { seal: 0, reset: 0, active: false }, pages: Vec::new() }
    }

    pub fn charged(&self) -> u64 {
        self.charged
    }

    fn observe(&mut self, epoch: Epoch) {
        if self.epoch.reset != epoch.reset {
            self.charged = 0;
            self.pages.clear();
        } else if self.epoch.seal != epoch.seal {
            self.pages.clear();
        }
        self.epoch = epoch;
    }

    /// Admit `[range.start, range.end)` and an optional EOF tail page as one
    /// transaction. A refused range never invokes `write`. A failed write
    /// commits no keys or charges. No allocation can fail after `write`.
    /// `inode` includes the on-disk generation, so reuse is a distinct charge.
    pub fn write<T, E>(
        &mut self,
        epoch: Epoch,
        inode: u64,
        range: Range<u64>,
        tail: Option<u64>,
        write: impl FnOnce() -> Result<T, E>,
    ) -> Result<Result<T, E>, Refusal> {
        self.observe(epoch);
        if !epoch.active {
            return Ok(write());
        }
        let len = range.end.checked_sub(range.start).ok_or(Refusal::Full)?;
        let first = self.pages.partition_point(|key| *key < (inode, range.start));
        let last = self.pages.partition_point(|key| *key < (inode, range.end));
        let tail = tail.filter(|p| !range.contains(p) && self.pages.binary_search(&(inode, *p)).is_err());
        let missing = (len - (last - first) as u64).checked_add(u64::from(tail.is_some())).ok_or(Refusal::Full)?;
        let charged = self.charged.checked_add(missing).filter(|n| *n <= self.limit).ok_or(Refusal::Full)?;
        let missing = usize::try_from(missing).map_err(|_| Refusal::NoMemory)?;
        let required = self.pages.len().checked_add(missing).ok_or(Refusal::NoMemory)?;
        if required > self.pages.capacity() {
            // Geometric growth, capped by the limit: sequential page writes
            // do not reallocate the entire set on every admission.
            let limit = usize::try_from(self.limit).unwrap_or(usize::MAX);
            let capacity = required.max(self.pages.capacity().saturating_mul(2)).min(limit);
            self.pages.try_reserve_exact(capacity - self.pages.len()).map_err(|_| Refusal::NoMemory)?;
        }
        let result = write();
        if result.is_ok() {
            for page in range.chain(tail) {
                if let Err(at) = self.pages.binary_search(&(inode, page)) {
                    self.pages.insert(at, (inode, page));
                }
            }
            self.charged = charged;
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const OPEN: Epoch = Epoch { seal: 1, reset: 0, active: true };
    fn charge(q: &mut StoreQuota, epoch: Epoch, inode: u64, range: Range<u64>) -> Result<(), Refusal> {
        q.write(epoch, inode, range, None, || Ok::<_, ()>(())).map(|r| r.unwrap())
    }

    #[test]
    fn distinct_page_charging() {
        let mut q = StoreQuota::new(4);
        charge(&mut q, OPEN, 1, 0..2).unwrap();
        charge(&mut q, OPEN, 2, 0..1).unwrap();
        charge(&mut q, OPEN, (1 << 32) | 1, 0..1).unwrap();
        assert_eq!(q.charged(), 4);
        assert_eq!(q.pages.len(), 4);
    }

    #[test]
    fn rewrite_free() {
        let mut q = StoreQuota::new(256);
        for _ in 0..100 {
            charge(&mut q, OPEN, 1, 0..256).unwrap();
        }
        assert_eq!(q.charged(), 256);
        assert_eq!(q.pages.len(), 256);
    }

    #[test]
    fn set_bounded_by_limit() {
        let mut q = StoreQuota::new(7);
        for page in 0..32 {
            assert_eq!(charge(&mut q, OPEN, 1, page..page + 1).is_ok(), page < 7);
            assert!(q.pages.len() <= 7);
            assert!(q.pages.capacity() <= 7);
        }
        assert_eq!(q.charged(), 7);
    }

    #[test]
    fn seal_clears_set_keeps_count() {
        let mut q = StoreQuota::new(3);
        charge(&mut q, OPEN, 1, 0..2).unwrap();
        let sealed = Epoch { seal: 2, ..OPEN };
        charge(&mut q, sealed, 1, 0..1).unwrap();
        assert_eq!(q.pages, [(1, 0)]);
        assert_eq!(q.charged(), 3);
        assert_eq!(charge(&mut q, sealed, 1, 1..2), Err(Refusal::Full));
    }

    #[test]
    fn undo_commit_reset() {
        let mut q = StoreQuota::new(2);
        charge(&mut q, OPEN, 1, 0..2).unwrap();
        let undo = Epoch { reset: 1, ..OPEN };
        charge(&mut q, undo, 2, 4..6).unwrap();
        assert_eq!(q.charged(), 2);
        assert_eq!(q.pages, [(2, 4), (2, 5)]);
        let commit = Epoch { reset: 2, active: false, ..OPEN };
        charge(&mut q, commit, 3, 0..10).unwrap();
        assert_eq!(q.charged(), 0);
        assert!(q.pages.is_empty());
        charge(&mut q, Epoch { seal: 3, active: true, ..commit }, 1, 0..2).unwrap();
        assert_eq!(q.charged(), 2);
    }

    #[test]
    fn no_layer_no_charge() {
        let mut q = StoreQuota::new(0);
        charge(&mut q, Epoch::default(), 1, 0..u64::MAX).unwrap();
        assert_eq!(q.charged(), 0);
        assert_eq!(q.pages.capacity(), 0);
    }

    #[test]
    fn refusal_leaves_count_unchanged() {
        let mut q = StoreQuota::new(2);
        charge(&mut q, OPEN, 1, 1..2).unwrap();
        assert_eq!(q.write(OPEN, 1, 0..3, None, || -> Result<(), ()> { panic!("refused write") }), Err(Refusal::Full));
        assert_eq!(q.charged(), 1);
        assert_eq!(q.pages, [(1, 1)]);
        assert_eq!(charge(&mut q, OPEN, 1, 0..u64::MAX), Err(Refusal::Full));
        assert_eq!(q.charged(), 1);
    }

    #[test]
    fn failed_write_does_not_charge_and_tail_is_deduplicated() {
        let mut q = StoreQuota::new(2);
        assert_eq!(q.write(OPEN, 1, 4..5, Some(0), || Err::<(), _>(7)), Ok(Err(7)));
        assert_eq!(q.charged(), 0);
        assert!(q.pages.is_empty());
        assert_eq!(q.write(OPEN, 1, 4..5, Some(0), || Ok::<_, ()>(())), Ok(Ok(())));
        assert_eq!(q.pages, [(1, 0), (1, 4)]);
        assert_eq!(q.write(OPEN, 1, 4..5, Some(4), || Ok::<_, ()>(())), Ok(Ok(())));
        assert_eq!(q.charged(), 2);
    }

    #[test]
    fn unrepresentable_set_refuses_before_write() {
        let mut q = StoreQuota::new(u64::MAX);
        let too_many = (isize::MAX as u64 / core::mem::size_of::<(u64, u64)>() as u64) + 1;
        assert_eq!(
            q.write(OPEN, 1, 0..too_many, None, || -> Result<(), ()> { panic!("allocation refused") }),
            Err(Refusal::NoMemory)
        );
        assert_eq!(q.charged(), 0);
        assert_eq!(q.pages.capacity(), 0);
    }

    #[test]
    fn concurrent_charges_never_exceed_limit() {
        use std::sync::{Arc, Barrier, Mutex};
        let quota = Arc::new(Mutex::new(StoreQuota::new(7)));
        let barrier = Arc::new(Barrier::new(16));
        let threads: Vec<_> = (0..16)
            .map(|i| {
                let (quota, barrier) = (quota.clone(), barrier.clone());
                std::thread::spawn(move || {
                    barrier.wait();
                    let mut q = quota.lock().unwrap();
                    let result = charge(&mut q, OPEN, i, 0..1);
                    assert!(q.charged() <= 7);
                    result.is_ok()
                })
            })
            .collect();
        let successes = threads.into_iter().map(|t| usize::from(t.join().unwrap())).sum::<usize>();
        assert_eq!(successes, 7);
        assert_eq!(quota.lock().unwrap().charged(), 7);
    }
}
