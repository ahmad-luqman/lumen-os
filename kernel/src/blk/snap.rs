//! Kernel `BlockDevice` wrapper around [`lumen_snap::SnapEngine`] (M11 N1, #655).
//!
//! `SnapDevice` sits between `BlockCache` (Lock 7) and `VirtioBlkDevice`
//! (Lock 8). Its internal `state` is Lock 7a (`SleepMutex`), which takes Lock 8
//! of the base device and of the store device one at a time, never both.

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use lumen_bcache::{BlockDevice, BlockError, BlockInfo};
use lumen_snap::{
    CommitReport, LayerSummary, OpenError, RecoveryReport, SnapEngine, SnapError, StoreStatus, UndoTarget,
};

use crate::sync::SleepMutex;

/// Block-level copy-on-write snapshot device wrapping a base volume and a
/// snapshot store (`ARCHITECTURE.md` section 8, N1; Lock 7a).
pub struct SnapDevice {
    base_blk_id: usize,
    store_blk_id: usize,
    base_info: BlockInfo,
    store_id: [u8; 16],
    /// Set when a CoW write runs out of free store blocks so `ext4`'s
    /// `LatchedCache` classifies the trip as `StoreFull` rather than `Device`.
    store_full: AtomicBool,
    /// Lock 7a (`SleepMutex`): guards the layer table, block maps, merged
    /// index, and store allocator. Takes Lock 8 of `base` and `store` strictly
    /// one at a time.
    state: SleepMutex<SnapEngine<Arc<dyn BlockDevice>, Arc<dyn BlockDevice>>>,
}

impl SnapDevice {
    /// Open `store` paired with `base` and run boot recovery.
    ///
    /// Never formats a disk. Leaves both disks untouched on `NotAStore`,
    /// `ForeignStore`, or `CommitMapUnreadable`.
    pub fn open_and_recover(
        base_blk_id: usize,
        base: Arc<dyn BlockDevice>,
        store_blk_id: usize,
        store: Arc<dyn BlockDevice>,
    ) -> Result<(Arc<Self>, RecoveryReport), OpenError> {
        let (engine, report) = SnapEngine::open_and_recover(base, store)?;
        let base_info = engine.info();
        let store_id = engine.store_id();
        Ok((
            Arc::new(Self {
                base_blk_id,
                store_blk_id,
                base_info,
                store_id,
                store_full: AtomicBool::new(false),
                state: SleepMutex::new(engine),
            }),
            report,
        ))
    }

    /// Logical `blk` id of the base volume.
    #[allow(dead_code)]
    pub fn base_blk_id(&self) -> usize {
        self.base_blk_id
    }

    /// Logical `blk` id of the snapshot store.
    #[allow(dead_code)]
    pub fn store_blk_id(&self) -> usize {
        self.store_blk_id
    }

    /// 128-bit store identifier.
    pub fn store_id(&self) -> [u8; 16] {
        self.store_id
    }

    /// Whether a write failed because the snapshot store had no free blocks.
    pub fn is_store_full(&self) -> bool {
        self.store_full.load(Ordering::Acquire)
    }

    /// Reset the `store_full` flag (used by N2 live undo after freeing blocks).
    #[allow(dead_code)]
    pub fn clear_store_full(&self) {
        self.store_full.store(false, Ordering::Release);
    }

    /// Audit region `(start_block, block_count)` in 4 KiB store blocks (for C1).
    #[allow(dead_code)]
    pub fn audit_region(&self) -> (u64, u64) {
        self.state.lock().audit_region()
    }

    /// Whether any snapshot layer exists (base is frozen).
    pub fn has_layers(&self) -> bool {
        self.state.lock().has_layers()
    }

    /// Pending N1 next-boot undo target, if any.
    pub fn undo_pending(&self) -> Option<u32> {
        self.state.lock().undo_pending()
    }

    /// Record whether the base superblock carries this store's marker.
    pub fn set_base_marked(&self, marked: bool) {
        self.state.lock().set_base_marked(marked);
    }

    /// Current status for `snap status`.
    pub fn status(&self) -> StoreStatus {
        self.state.lock().status()
    }

    /// Snapshot layers ordered oldest to newest for `snap list`.
    pub fn list_layers(&self) -> Vec<LayerSummary> {
        self.state.lock().list_layers()
    }

    /// Check whether a new snapshot is allowed right now (no I/O).
    pub fn can_take_snapshot(&self) -> Result<(), SnapError> {
        self.state.lock().can_take_snapshot()
    }

    /// Seal the current Open layer (if any) and open layer `N`.
    pub fn take_snapshot(&self, label: &str, created_sec: i64) -> Result<u32, SnapError> {
        self.state.lock().take_snapshot(label, created_sec)
    }

    /// Fold all layers into the base device and clear the store table
    /// (commit steps 2..=5a). The caller clears the base superblock marker last.
    pub fn commit_layers(&self) -> Result<CommitReport, SnapError> {
        self.state.lock().commit_layers()
    }

    /// Record `undo_target` durably in the store table (N1 next-boot undo).
    pub fn schedule_undo(&self, target: UndoTarget) -> Result<u32, SnapError> {
        self.state.lock().schedule_undo(target)
    }

    /// Persist Open map pages and durably set `clean = true` before power-off.
    pub fn mark_clean(&self) -> Result<(), SnapError> {
        self.state.lock().mark_clean()
    }

    /// Durably clear `clean` on rw mount or after a failed power-off.
    pub fn clear_clean_if_set(&self) -> Result<(), SnapError> {
        self.state.lock().clear_clean_if_set()
    }
}

fn map_snap_block_err(err: SnapError, store_full: &AtomicBool) -> BlockError {
    match err {
        SnapError::Io(e) => e,
        SnapError::StoreFull => {
            store_full.store(true, Ordering::Release);
            BlockError::Io
        }
        SnapError::ReadOnly => BlockError::ReadOnly,
        SnapError::TooManyLayers | SnapError::NoSnapshots | SnapError::NotFound | SnapError::Format(_) => {
            BlockError::Io
        }
    }
}

impl BlockDevice for SnapDevice {
    fn info(&self) -> BlockInfo {
        self.base_info
    }

    fn read_sectors(&self, lba: u64, buf: &mut [u8]) -> Result<(), BlockError> {
        self.state.lock().read_sectors(lba, buf).map_err(|e| map_snap_block_err(e, &self.store_full))
    }

    fn write_sectors(&self, lba: u64, buf: &[u8]) -> Result<(), BlockError> {
        self.state.lock().write_sectors(lba, buf).map_err(|e| map_snap_block_err(e, &self.store_full))
    }

    fn flush(&self) -> Result<(), BlockError> {
        self.state.lock().flush().map_err(|e| map_snap_block_err(e, &self.store_full))
    }
}
