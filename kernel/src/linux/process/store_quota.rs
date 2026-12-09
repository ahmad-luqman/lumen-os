//! Kernel ownership and serialization of a sandbox's snapshot quota (#663).

use crate::sync::SleepMutex;
use core::ops::Range;
use core::sync::atomic::{AtomicBool, Ordering};
use lumen_proc::store_quota::{Epoch, Refusal};
use lumen_vfs::VfsError;

/// Immutable sandbox authority, inherited by every process independently of
/// its address space. The accounting lock follows page-cache Lock 5 and
/// precedes filesystem Lock 6; it is never taken by writeback or a snap closer.
pub(crate) struct StoreQuota {
    id: u64,
    state: SleepMutex<lumen_proc::store_quota::StoreQuota>,
    warned: AtomicBool,
}

impl StoreQuota {
    pub(crate) fn new(id: u64, blocks: u64) -> Self {
        Self {
            id,
            state: SleepMutex::new(lumen_proc::store_quota::StoreQuota::new(blocks)),
            warned: AtomicBool::new(false),
        }
    }

    /// Run a write only after its whole page range fits; commit the charge
    /// only on success. The caller keeps the volume's snap gate entered.
    pub(crate) fn write<T>(
        &self,
        epoch: Epoch,
        inode: u64,
        range: Range<u64>,
        tail: Option<u64>,
        write: impl FnOnce() -> Result<T, VfsError>,
    ) -> Result<T, VfsError> {
        let result = self.state.lock().write(epoch, inode, range, tail, write);
        match result {
            Ok(result) => result,
            Err(Refusal::Full) => {
                self.warn_full();
                Err(VfsError::NoSpc)
            }
            Err(Refusal::NoMemory) => Err(VfsError::NoMem),
        }
    }

    fn warn_full(&self) {
        if !self.warned.swap(true, Ordering::Relaxed) {
            log::warn!(target: "snap", "sandbox {}: store quota exhausted (ENOSPC)", self.id);
        }
    }

    /// Shared writable faults have a page identity and process before PTE
    /// publication. Failed installations leave no charge; quota refusal is
    /// SIGBUS, as for other file-backed ENOSPC faults.
    pub(crate) fn fault(
        &self,
        epoch: Epoch,
        inode: u64,
        index: u64,
        install: impl FnOnce() -> crate::mm::user_vm::FaultResult,
    ) -> crate::mm::user_vm::FaultResult {
        use crate::mm::user_vm::FaultResult;
        let result = self.state.lock().write(epoch, inode, index..index + 1, None, || match install() {
            result @ FaultResult::Resolved(_) => Ok(result),
            error => Err(error),
        });
        match result {
            Ok(Ok(result)) | Ok(Err(result)) => result,
            Err(Refusal::Full) => {
                self.warn_full();
                FaultResult::BusError
            }
            Err(Refusal::NoMemory) => FaultResult::OutOfMemory,
        }
    }

    #[cfg(feature = "ktest")]
    pub(crate) fn charged(&self) -> u64 {
        self.state.lock().charged()
    }
}
