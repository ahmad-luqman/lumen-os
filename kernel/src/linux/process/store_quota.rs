//! Kernel ownership and serialization of a sandbox's snapshot quota (#663).
//!
//! Writes/truncate take this sleeping lock under Locks 4 and 5, then may take
//! 6 through 8. Shared write faults take it under Lock 1 alone, then the
//! page-table lock. Writeback, reclaim and gate closers never acquire it.

use crate::sync::SleepMutex;
use core::ops::Range;
use lumen_proc::store_quota::{Epoch, Refusal};
use lumen_vfs::VfsError;

struct State {
    accounting: lumen_proc::store_quota::StoreQuota,
    warned: u8,
    warning_epoch: u64,
}

/// Immutable sandbox authority, inherited by every descendant independently
/// of its address space. Every admitted operation is serialized to completion.
pub(crate) struct StoreQuota {
    id: u64,
    state: SleepMutex<State>,
}

impl StoreQuota {
    pub(crate) fn new(id: u64, blocks: u64) -> Self {
        Self {
            id,
            state: SleepMutex::new(State {
                accounting: lumen_proc::store_quota::StoreQuota::new(blocks),
                warned: 0,
                warning_epoch: 0,
            }),
        }
    }

    fn admit<T, E>(
        &self,
        volume: [u8; 16],
        epoch: Epoch,
        inode: u64,
        pages: (Range<u64>, Option<u64>),
        error: impl FnOnce(Refusal) -> E,
        write: impl FnOnce() -> Result<T, E>,
    ) -> Result<T, E> {
        let mut state = self.state.lock();
        let result = state.accounting.write(epoch, volume, inode, pages.0, pages.1, write);
        let reset = state.accounting.reset_epoch();
        if state.warning_epoch != reset {
            state.warned = 0;
            state.warning_epoch = reset;
        }
        match result {
            Ok(result) => result,
            Err(refusal) => {
                let bit = match refusal {
                    Refusal::Full => 1,
                    Refusal::NoMemory => 2,
                    Refusal::OtherVolume => 4,
                };
                if state.warned & bit == 0 {
                    state.warned |= bit;
                    match refusal {
                        Refusal::Full => log::warn!(target: "snap",
                            "sandbox {}: store quota of {} blocks reached ({} charged); writes get ENOSPC until undo or snap commit",
                            self.id, state.accounting.limit(), state.accounting.charged()),
                        Refusal::NoMemory => log::warn!(target: "snap",
                            "sandbox {}: store quota page set could not grow; writes get ENOMEM", self.id),
                        Refusal::OtherVolume => log::warn!(target: "snap",
                            "sandbox {}: store quota belongs to another snapshot volume; writes get ENOSPC", self.id),
                    }
                }
                Err(error(refusal))
            }
        }
    }

    /// Run a write only after its whole page range fits; commit the charge
    /// only on success. The caller keeps the volume's snap gate entered.
    pub(crate) fn write<T>(
        &self,
        volume: [u8; 16],
        epoch: Epoch,
        inode: u64,
        range: Range<u64>,
        tail: Option<u64>,
        write: impl FnOnce() -> Result<T, VfsError>,
    ) -> Result<T, VfsError> {
        self.admit(
            volume,
            epoch,
            inode,
            (range, tail),
            |e| match e {
                Refusal::Full | Refusal::OtherVolume => VfsError::NoSpc,
                Refusal::NoMemory => VfsError::NoMem,
            },
            write,
        )
    }

    /// Failed writable-PTE installations leave no charge. Quota refusal maps
    /// to file-backed ENOSPC's SIGBUS, or EFAULT for a kernel user-copy store.
    pub(crate) fn fault(
        &self,
        volume: [u8; 16],
        epoch: Epoch,
        inode: u64,
        index: u64,
        install: impl FnOnce() -> crate::mm::user_vm::FaultResult,
    ) -> crate::mm::user_vm::FaultResult {
        use crate::mm::user_vm::FaultResult;
        self.admit(
            volume,
            epoch,
            inode,
            (index..index + 1, None),
            |e| match e {
                Refusal::Full | Refusal::OtherVolume => FaultResult::BusError,
                Refusal::NoMemory => FaultResult::OutOfMemory,
            },
            || match install() {
                result @ FaultResult::Resolved(_) => Ok(result),
                error => Err(error),
            },
        )
        .unwrap_or_else(|e| e)
    }

    #[cfg(feature = "ktest")]
    pub(crate) fn charged(&self) -> u64 {
        self.state.lock().accounting.charged()
    }

    #[cfg(feature = "ktest")]
    pub(crate) fn limit(&self) -> u64 {
        self.state.lock().accounting.limit()
    }
}

crate::ktest!(
    fn store_quota_warnings_report_reason_and_rearm_after_undo() {
        use crate::kassert_eq;
        let mut epoch = Epoch { seal: 1, active: true, ..Epoch::default() };
        epoch.lineage[0] = 1;
        let quota = StoreQuota::new(69001, 1);
        kassert_eq!(quota.write([1; 16], epoch, 1, 0..1, None, || Ok(())), Ok(()));
        for _ in 0..2 {
            kassert_eq!(quota.write([1; 16], epoch, 1, 1..2, None, || Ok(())), Err(VfsError::NoSpc));
        }
        epoch.reset = 1;
        epoch.lineage[0] = 2;
        kassert_eq!(quota.write([1; 16], epoch, 2, 0..1, None, || Ok(())), Ok(()));
        for _ in 0..2 {
            kassert_eq!(quota.write([1; 16], epoch, 2, 1..2, None, || Ok(())), Err(VfsError::NoSpc));
            kassert_eq!(quota.write([2; 16], epoch, 2, 0..1, None, || Ok(())), Err(VfsError::NoSpc));
        }
        let huge = StoreQuota::new(69002, u64::MAX);
        let too_many = isize::MAX as u64 / 16 + 1;
        for _ in 0..2 {
            kassert_eq!(huge.write([1; 16], epoch, 1, 0..too_many, None, || Ok(())), Err(VfsError::NoMem));
        }
        let mut out = alloc::vec![0; crate::klog::RING_BYTES];
        let (n, _) = crate::klog::copy_recent(&mut out);
        let text = core::str::from_utf8(&out[..n]).map_err(|_| "log utf8")?;
        kassert_eq!(text.matches("WARN  snap: sandbox 69001: store quota of 1 blocks reached (1 charged); writes get ENOSPC until undo or snap commit").count(), 2);
        kassert_eq!(
            text.matches(
                "WARN  snap: sandbox 69001: store quota belongs to another snapshot volume; writes get ENOSPC"
            )
            .count(),
            1
        );
        kassert_eq!(
            text.matches("WARN  snap: sandbox 69002: store quota page set could not grow; writes get ENOMEM").count(),
            1
        );
        Ok(())
    }
);
