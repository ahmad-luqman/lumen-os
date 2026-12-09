//! Bounded snapshot write-request accounting (#663), serialized by the caller.

use alloc::vec::Vec;
use core::ops::Range;

/// Maximum live layers in the snapshot store.
pub const MAX_LAYERS: usize = 64;

/// A volume's successful layer transitions. The snap gate keeps this snapshot
/// stable throughout admission and the associated write.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Epoch {
    /// The newest layer identity issued; it also advances on an undo.
    pub seal: u64,
    /// Re-arms warnings only; accounting restoration follows the lineage.
    pub reset: u64,
    pub active: bool,
    /// Nonzero identities of live layer contents, oldest first; zero suffix.
    /// A seal appends an identity. Undo replaces the emptied target identity
    /// and drops its suffix, so a transition the quota did not see is still detected.
    pub lineage: [u64; MAX_LAYERS],
}

impl Default for Epoch {
    fn default() -> Self {
        Self { seal: 0, reset: 0, active: false, lineage: [0; MAX_LAYERS] }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Full,
    NoMemory,
    OtherVolume,
}

/// A sorted set costs 16 bytes per charged page, with capacity bounded by the
/// limit. Charges survive a seal; keys do not. At most 64 cumulative layer
/// counts retain the charges of the surviving prefix. The store's `undo K`
/// drops layers above K and empties K into a new Open layer, so we restore
/// the count BELOW K, not K's former total. Undo to the first layer retains
/// no charged layers; commit removes all layers. Unobserved seals inherit
/// the same count, and lineage identities distinguish an unseen undo/reseal
/// from continued growth. No process traversal or event log is needed.
/// Callers must serialize the entire admission, write and accounting commit.
pub struct StoreQuota {
    limit: u64,
    charged: u64,
    epoch: Epoch,
    pages: Vec<(u64, u64)>,
    totals: [u64; MAX_LAYERS],
    volume: Option<[u8; 16]>,
}

impl StoreQuota {
    pub const fn new(limit_blocks: u64) -> Self {
        Self {
            limit: limit_blocks,
            charged: 0,
            epoch: Epoch { seal: 0, reset: 0, active: false, lineage: [0; MAX_LAYERS] },
            pages: Vec::new(),
            totals: [0; MAX_LAYERS],
            volume: None,
        }
    }

    pub fn charged(&self) -> u64 {
        self.charged
    }

    pub fn reset_epoch(&self) -> u64 {
        self.epoch.reset
    }

    pub fn limit(&self) -> u64 {
        self.limit
    }

    fn observe(&mut self, epoch: Epoch) {
        if self.epoch != epoch {
            let common = self
                .epoch
                .lineage
                .iter()
                .zip(epoch.lineage)
                .take_while(|(old, new)| **old != 0 && **old == *new)
                .count();
            self.charged = if common == 0 { 0 } else { self.totals[common - 1] };
            self.totals[common..].fill(self.charged);
            self.pages.clear();
            self.epoch = epoch;
        }
    }

    /// Admit `[range.start, range.end)` and an optional EOF tail page as one
    /// transaction. A refused range never invokes `write`. A failed write
    /// commits no keys or charges. No allocation can fail after `write`.
    /// `inode` includes the on-disk generation, so reuse is a distinct charge.
    pub fn write<T, E>(
        &mut self,
        epoch: Epoch,
        volume: [u8; 16],
        inode: u64,
        range: Range<u64>,
        tail: Option<u64>,
        write: impl FnOnce() -> Result<T, E>,
    ) -> Result<Result<T, E>, Refusal> {
        // An unrelated volume must not alter this quota's epochs or counts.
        if self.volume.is_some_and(|bound| bound != volume) {
            return if epoch.active { Err(Refusal::OtherVolume) } else { Ok(write()) };
        }
        self.observe(epoch);
        if !epoch.active {
            return Ok(write());
        }
        debug_assert!(range.start <= range.end);
        let len = range.end - range.start;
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
            // Exact-size replacement moves the higher keys once. Reservation
            // above covers the entire replacement plus the optional tail.
            drop(self.pages.splice(first..last, range.map(|page| (inode, page))));
            if let Some(page) = tail {
                let at = self.pages.binary_search(&(inode, page)).unwrap_err();
                self.pages.insert(at, (inode, page));
            }
            self.charged = charged;
            if missing != 0 {
                self.volume = Some(volume);
            }
            let depth = epoch.lineage.iter().take_while(|id| **id != 0).count();
            debug_assert!(depth != 0);
            self.totals[depth - 1] = charged;
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const fn epoch(ids: &[u64], reset: u64) -> Epoch {
        let mut lineage = [0; MAX_LAYERS];
        let mut i = 0;
        while i < ids.len() {
            lineage[i] = ids[i];
            i += 1;
        }
        Epoch { seal: if ids.is_empty() { 0 } else { ids[ids.len() - 1] }, reset, active: !ids.is_empty(), lineage }
    }
    const OPEN: Epoch = epoch(&[1], 0);
    const VOLUME: [u8; 16] = [1; 16];
    fn charge(q: &mut StoreQuota, epoch: Epoch, inode: u64, range: Range<u64>) -> Result<(), Refusal> {
        q.write(epoch, VOLUME, inode, range, None, || Ok::<_, ()>(())).map(|r| r.unwrap())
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
        let sealed = epoch(&[1, 2], 0);
        charge(&mut q, sealed, 1, 0..1).unwrap();
        assert_eq!(q.pages, [(1, 0)]);
        assert_eq!(q.charged(), 3);
        assert_eq!(charge(&mut q, sealed, 1, 1..2), Err(Refusal::Full));
    }

    #[test]
    fn undo_commit_reset() {
        let mut q = StoreQuota::new(2);
        charge(&mut q, OPEN, 1, 0..2).unwrap();
        let undo = epoch(&[2], 1);
        charge(&mut q, undo, 2, 4..6).unwrap();
        assert_eq!(q.charged(), 2);
        assert_eq!(q.pages, [(2, 4), (2, 5)]);
        let commit = epoch(&[], 2);
        charge(&mut q, commit, 3, 0..10).unwrap();
        assert_eq!(q.charged(), 0);
        assert!(q.pages.is_empty());
        charge(&mut q, epoch(&[3], 2), 1, 0..2).unwrap();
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
        assert_eq!(
            q.write(OPEN, VOLUME, 1, 0..3, None, || -> Result<(), ()> { panic!("refused write") }),
            Err(Refusal::Full)
        );
        assert_eq!(q.charged(), 1);
        assert_eq!(q.pages, [(1, 1)]);
        assert_eq!(charge(&mut q, OPEN, 1, 0..u64::MAX), Err(Refusal::Full));
        assert_eq!(q.charged(), 1);
    }

    #[test]
    fn failed_write_does_not_charge_and_tail_is_deduplicated() {
        let mut q = StoreQuota::new(2);
        assert_eq!(q.write(OPEN, VOLUME, 1, 4..5, Some(0), || Err::<(), _>(7)), Ok(Err(7)));
        assert_eq!(q.charged(), 0);
        assert!(q.pages.is_empty());
        assert_eq!(q.write(OPEN, VOLUME, 1, 4..5, Some(0), || Ok::<_, ()>(())), Ok(Ok(())));
        assert_eq!(q.pages, [(1, 0), (1, 4)]);
        assert!(q.pages.capacity() <= 2, "reservation includes the tail slot");
        assert_eq!(q.write(OPEN, VOLUME, 1, 4..5, Some(4), || Ok::<_, ()>(())), Ok(Ok(())));
        assert_eq!(q.charged(), 2);
    }

    #[test]
    fn unrepresentable_set_refuses_before_write() {
        let mut q = StoreQuota::new(u64::MAX);
        let too_many = (isize::MAX as u64 / core::mem::size_of::<(u64, u64)>() as u64) + 1;
        assert_eq!(
            q.write(OPEN, VOLUME, 1, 0..too_many, None, || -> Result<(), ()> { panic!("allocation refused") }),
            Err(Refusal::NoMemory)
        );
        assert_eq!(q.charged(), 0);
        assert_eq!(q.pages.capacity(), 0);
    }

    #[test]
    fn low_range_after_high_keys_is_sorted_and_counted() {
        let mut q = StoreQuota::new(16384);
        charge(&mut q, OPEN, 2, 0..8192).unwrap();
        charge(&mut q, OPEN, 1, 0..8192).unwrap();
        assert_eq!(q.charged(), 16384);
        assert_eq!(q.pages.len(), 16384);
        assert!(q.pages.windows(2).all(|w| w[0] < w[1]));
        assert_eq!(q.pages[8191], (1, 8191));
        assert_eq!(q.pages[8192], (2, 0));
    }

    #[test]
    fn upper_boundary_is_exclusive() {
        let mut q = StoreQuota::new(2);
        charge(&mut q, OPEN, 1, 1..2).unwrap();
        charge(&mut q, OPEN, 1, 0..1).unwrap();
        assert_eq!(q.charged(), 2);
        assert_eq!(q.pages, [(1, 0), (1, 1)]);
    }

    #[test]
    fn tail_range_and_inode_identity() {
        let mut q = StoreQuota::new(5);
        q.write(OPEN, VOLUME, 1, 4..5, Some(4), || Ok::<_, ()>(())).unwrap().unwrap();
        assert_eq!(q.charged(), 1);
        for _ in 0..2 {
            q.write(OPEN, VOLUME, 1, 8..9, Some(0), || Ok::<_, ()>(())).unwrap().unwrap();
            assert_eq!(q.charged(), 3);
        }
        q.write(OPEN, VOLUME, 2, 8..9, Some(0), || Ok::<_, ()>(())).unwrap().unwrap();
        assert_eq!(q.charged(), 5);
        assert_eq!(q.pages.len(), 5);
    }

    #[test]
    fn huge_range_with_existing_charges_refuses() {
        let mut q = StoreQuota::new(u64::MAX);
        charge(&mut q, OPEN, 1, 0..2).unwrap();
        assert_eq!(charge(&mut q, OPEN, 2, 0..u64::MAX), Err(Refusal::Full));
        assert_eq!(q.charged(), 2);
    }

    #[test]
    fn undo_restores_only_surviving_layers() {
        let mut q = StoreQuota::new(6);
        charge(&mut q, OPEN, 1, 0..2).unwrap();
        charge(&mut q, epoch(&[1, 2], 0), 1, 0..2).unwrap();
        charge(&mut q, epoch(&[1, 2, 3], 0), 1, 0..2).unwrap();
        // Undo layer 2: layer 1 keeps two charges, layer 2 is emptied.
        charge(&mut q, epoch(&[1, 4], 1), 2, 0..1).unwrap();
        assert_eq!(q.charged(), 3);
        // Undo first: no older data survives, but an empty Open remains.
        charge(&mut q, epoch(&[5], 2), 3, 0..1).unwrap();
        assert_eq!(q.charged(), 1);
        charge(&mut q, epoch(&[], 3), 4, 0..8).unwrap();
        assert_eq!(q.charged(), 0);
    }

    #[test]
    fn seals_and_undo_observed_late() {
        let mut q = StoreQuota::new(3);
        charge(&mut q, OPEN, 1, 0..2).unwrap();
        charge(&mut q, epoch(&[1, 2, 3], 0), 2, 0..1).unwrap();
        assert_eq!(q.charged(), 3);
        // Unobserved undo to 2, then two seals: the prefix alone survives.
        charge(&mut q, epoch(&[1, 4, 5, 6], 1), 3, 0..1).unwrap();
        assert_eq!(q.charged(), 3);
        // Both seal and reset change, with no retained charged layer.
        charge(&mut q, epoch(&[7, 8], 2), 4, 0..1).unwrap();
        assert_eq!(q.charged(), 1);
        assert_eq!(q.pages, [(4, 0)]);
    }

    #[test]
    fn other_volume_cannot_reset_or_reuse_keys() {
        let mut q = StoreQuota::new(1);
        charge(&mut q, OPEN, 1, 0..1).unwrap();
        assert_eq!(q.write(Epoch::default(), [2; 16], 9, 0..4, None, || Ok::<_, ()>(())), Ok(Ok(())));
        assert_eq!(q.charged(), 1);
        assert_eq!(charge(&mut q, OPEN, 2, 0..1), Err(Refusal::Full));
        assert_eq!(
            q.write(epoch(&[9], 10), [2; 16], 1, 0..1, None, || -> Result<(), ()> { panic!("foreign volume write") }),
            Err(Refusal::OtherVolume)
        );
        assert_eq!(q.charged(), 1);
        assert_eq!(charge(&mut q, OPEN, 2, 0..1), Err(Refusal::Full));
        charge(&mut q, OPEN, 1, 0..1).unwrap();
    }

    #[test]
    fn unobserved_seals_fill_every_intermediate_total() {
        let mut q = StoreQuota::new(3);
        charge(&mut q, OPEN, 1, 0..2).unwrap();
        charge(&mut q, epoch(&[1, 2, 3, 4], 0), 1, 0..1).unwrap();
        assert_eq!(q.charged(), 3);
        // Undo only the newest layer: the two earlier unobserved seals
        // both carry 2, so one new charge brings the total back to 3.
        charge(&mut q, epoch(&[1, 2, 3, 5], 1), 2, 0..1).unwrap();
        assert_eq!(q.charged(), 3);
    }

    #[test]
    fn unobserved_seals_replace_stale_high_totals() {
        let mut q = StoreQuota::new(6);
        charge(&mut q, OPEN, 1, 0..2).unwrap();
        charge(&mut q, epoch(&[1, 2], 0), 1, 0..2).unwrap();
        charge(&mut q, epoch(&[1, 2, 3], 0), 1, 0..2).unwrap();
        assert_eq!(&q.totals[..3], &[2, 4, 6]);
        charge(&mut q, epoch(&[7], 1), 1, 0..1).unwrap();
        assert_eq!(q.charged(), 1);
        charge(&mut q, epoch(&[7, 8, 9], 1), 2, 0..1).unwrap();
        assert_eq!(q.charged(), 2);
        // Undo layer 9, observed by an empty write: layer 7 holds one
        // charge and layer 8 adds none. Neither stale 4 nor 6 survives.
        charge(&mut q, epoch(&[7, 8, 10], 2), 3, 0..0).unwrap();
        assert_eq!(q.charged(), 1);
    }

    #[test]
    fn tail_count_overflow_refuses_before_write() {
        let mut q = StoreQuota::new(u64::MAX);
        assert_eq!(
            q.write(OPEN, VOLUME, 1, 0..u64::MAX, Some(u64::MAX), || -> Result<(), ()> {
                panic!("overflowing request ran")
            }),
            Err(Refusal::Full)
        );
        assert_eq!(q.charged(), 0);
    }
}
